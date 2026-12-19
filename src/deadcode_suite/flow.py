"""Statement-level control flow and reaching definitions, without execution."""
import ast
from collections import deque
from dataclasses import dataclass, field

from typing import Protocol
from .model import Finding


@dataclass
class Block:
    id: int
    line: int
    kind: str
    ast_node: ast.AST | None = field(repr=False, default=None)


@dataclass
class CFG:
    path: str
    scope: str
    blocks: list[Block]
    edges: list[tuple[int, int, str]]
    owner: ast.AST = field(repr=False)

    def successors(self):
        result = {block.id: [] for block in self.blocks}
        for start, end, _ in self.edges:
            result[start].append(end)
        return result

    def reachable(self):
        successors = self.successors()
        seen, pending = set(), [0]
        while pending:
            node = pending.pop()
            if node not in seen:
                seen.add(node)
                pending.extend(successors[node])
        return seen

    def to_dict(self):
        reached = self.reachable()
        return {"path": self.path, "scope": self.scope,
                "blocks": [{"id": b.id, "line": b.line, "kind": b.kind,
                            "reachable": b.id in reached} for b in self.blocks],
                "edges": [{"from": a, "to": b, "kind": k} for a, b, k in self.edges]}


class Builder:
    def __init__(self, path, scope, owner):
        self.graph = CFG(path, scope, [Block(0, getattr(owner, "lineno", 1), "entry"),
                                      Block(1, getattr(owner, "end_lineno", None) or max((getattr(n, "end_lineno", 1) or 1 for n in owner.body), default=1), "exit")], [], owner)

    def node(self, stmt, kind=None):
        idx = len(self.graph.blocks)
        if idx >= 10000:
            raise ValueError("CFG block budget exceeded")
        self.graph.blocks.append(Block(idx, stmt.lineno, kind or type(stmt).__name__, stmt))
        return idx

    def edge(self, a, b, kind="next"):
        self.graph.edges.append((a, b, kind))

    def branch(self, test, node, yes, no):
        value = test.value if isinstance(test, ast.Constant) and type(test.value) is bool else None
        if value is not False:
            self.edge(node, yes, "true")
        if value is not True:
            self.edge(node, no, "false")

    def sequence(self, body, follow, loop=None, on_return=1, on_raise=1, exceptional=None):
        for stmt in reversed(body):
            node = self.node(stmt)
            if isinstance(stmt, ast.If):
                self.branch(stmt.test, node, self.sequence(stmt.body, follow, loop, on_return, on_raise, exceptional),
                            self.sequence(stmt.orelse, follow, loop, on_return, on_raise, exceptional))
            elif isinstance(stmt, ast.While):
                otherwise = self.sequence(stmt.orelse, follow, loop, on_return, on_raise, exceptional)
                body_start = self.sequence(stmt.body, node, (follow, node), on_return, on_raise, exceptional)
                self.branch(stmt.test, node, body_start, otherwise)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                otherwise = self.sequence(stmt.orelse, follow, loop, on_return, on_raise, exceptional)
                bind = self.node(stmt, "loop-bind")
                self.edge(node, bind, "iterate")
                self.edge(node, otherwise, "exhausted")
                self.edge(bind, self.sequence(stmt.body, node, (follow, node), on_return, on_raise, exceptional))
            elif isinstance(stmt, (ast.Return, ast.Raise)):
                self.edge(node, on_return if isinstance(stmt, ast.Return) else on_raise, "return" if isinstance(stmt, ast.Return) else "raise")
            elif isinstance(stmt, (ast.Break, ast.Continue)):
                self.edge(node, loop[0 if isinstance(stmt, ast.Break) else 1] if loop else 1,
                          "break" if isinstance(stmt, ast.Break) else "continue")
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                # Enter left-to-right, exit right-to-left on every completion.
                # Unknown exit methods may suppress an exception, not a return.
                self.graph.blocks[node].kind = "with-header"
                def enter(index, normal, returned, raised, inner_loop, failure):
                    if index == len(stmt.items):
                        return self.sequence(stmt.body, normal, inner_loop, returned, raised, raised)
                    item = stmt.items[index]
                    single = ast.copy_location(type(stmt)(items=[item], body=[], type_comment=None), stmt)
                    def cleanup(dest, suppress=False):
                        end = self.node(single, "with-exit")
                        self.edge(end, dest, "exit-context")
                        if suppress and normal != dest:
                            self.edge(end, normal, "possible-suppression")
                        return end
                    after = cleanup(normal)
                    ret = cleanup(returned)
                    error = cleanup(raised, True)
                    loops = tuple(cleanup(x) for x in inner_loop) if inner_loop else None
                    start = self.node(single, "with-enter")
                    self.edge(start, enter(index + 1, after, ret, error, loops, error), "enter-context")
                    self.edge(start, failure, "exception")
                    return start
                self.edge(node, enter(0, follow, on_return, exceptional if exceptional is not None else on_raise,
                                      loop, exceptional if exceptional is not None else on_raise))
            elif isinstance(stmt, ast.Try):
                # Clone finally for each completion reason so return/break cannot
                # accidentally reach the normal continuation.
                routes = {}
                def cleanup(dest):
                    if dest not in routes:
                        routes[dest] = self.sequence(stmt.finalbody, dest, loop, on_return, on_raise, exceptional)
                    return routes[dest]
                normal, returned, raised = cleanup(follow), cleanup(on_return), cleanup(on_raise)
                inner_loop = tuple(cleanup(x) for x in loop) if loop else None
                dispatch = self.node(stmt, "exception-dispatch")
                if not any(h.type is None for h in stmt.handlers):
                    self.edge(dispatch, raised, "unhandled")
                for handler in stmt.handlers:
                    entry = self.node(handler, "except")
                    target = self.sequence(handler.body, normal, inner_loop, returned, raised, raised)
                    self.edge(entry, target)
                    self.edge(dispatch, entry, "handler")
                otherwise = self.sequence(stmt.orelse, normal, inner_loop, returned, raised, raised)
                self.edge(node, self.sequence(stmt.body, otherwise, inner_loop, returned, dispatch, dispatch))
            else:
                # Match and exception groups retain opaque interiors.
                if isinstance(stmt, (ast.TryStar, ast.Match)):
                    self.graph.blocks[node].kind = "opaque-" + type(stmt).__name__
                    # An opaque body can contain a loop break or continue.
                    if loop:
                        self.edge(node, loop[0], "possible-break")
                        self.edge(node, loop[1], "possible-continue")
                self.edge(node, follow)
            if (exceptional is not None and not isinstance(stmt, (ast.Break, ast.Continue, ast.Pass, ast.Raise, ast.Try))
                    and not (isinstance(stmt, ast.Return) and (stmt.value is None or isinstance(stmt.value, ast.Constant)))):
                self.edge(node, exceptional, "exception")
            follow = node
        return follow

    def build(self):
        self.edge(0, self.sequence(self.graph.owner.body, 1))
        # Entry/exit IDs remain stable for SDK consumers; other IDs follow source order.
        old = self.graph.blocks
        ordered = old[:2] + sorted(old[2:], key=lambda b: (b.line, b.id))
        remap = {b.id: i for i, b in enumerate(ordered)}
        self.graph.edges = sorted((remap[a], remap[b], k) for a, b, k in self.graph.edges)
        for i, b in enumerate(ordered):
            b.id = i
        self.graph.blocks = ordered
        return self.graph


class SourceLike(Protocol):
    path: str
    tree: ast.Module


def build_cfgs(source: SourceLike):
    graphs = [Builder(source.path, "<module>", source.tree).build()]
    def visit(node, prefix=""):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                if not isinstance(child, ast.ClassDef):
                    graphs.append(Builder(source.path, f"{name}@{child.lineno}", child).build())
                visit(child, name + ".")
            else:
                visit(child, prefix)
    visit(source.tree)
    return graphs


def parameters(owner):
    if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    args = owner.args
    return [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                            *([args.vararg] if args.vararg else []), *([args.kwarg] if args.kwarg else []))]


def target_names(node):
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Tuple, ast.List)):
        return set().union(*(target_names(x) for x in node.elts))
    if isinstance(node, ast.Starred):
        return target_names(node.value)
    return set()


def expressions(block):
    stmt = block.ast_node
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [stmt.items[0].context_expr] if block.kind == "with-enter" else []
    if isinstance(stmt, ast.Try):
        return []
    if isinstance(stmt, ast.ExceptHandler):
        return [stmt.type] if stmt.type else []
    if isinstance(stmt, (ast.If, ast.While)):
        return [stmt.test]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [] if block.kind == "loop-bind" else [stmt.iter]
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or block.kind.startswith("opaque-"):
        return []
    if stmt is None:
        return []
    return [stmt]


def uses(block):
    names = {node.id for expr in expressions(block) for node in ast.walk(expr)
             if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    if isinstance(block.ast_node, ast.AugAssign):
        names.update(target_names(block.ast_node.target))
    return names


def definitions(block):
    stmt = block.ast_node
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return target_names(stmt.items[0].optional_vars) if block.kind == "with-enter" else set()
    if isinstance(stmt, ast.ExceptHandler):
        return {stmt.name} if stmt.name else set()
    if isinstance(stmt, ast.Assign):
        return set().union(*(target_names(x) for x in stmt.targets))
    if isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and stmt.value is not None:
        return target_names(stmt.target)
    if block.kind == "loop-bind":
        return target_names(stmt.target)
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return {stmt.name}
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        return {a.asname or a.name.split(".")[0] for a in stmt.names}
    return set()


def forward(graph, initial, transfer, merge, limit=50000, edge_transfer=None):
    """Finite monotone worklist over reachable blocks. Limit signals incompleteness."""
    states = {0: initial}
    pending, queued = deque([0]), {0}
    successors = {b.id: [] for b in graph.blocks}
    for a, b, kind in graph.edges:
        successors[a].append((b, kind))
    count = 0
    while pending:
        i = pending.popleft()
        queued.remove(i)
        count += 1
        if count > limit:
            raise ValueError("data-flow worklist budget exceeded")
        result = transfer(graph.blocks[i], states[i])
        for j, kind in successors[i]:
            outgoing = merge(states[i], result) if kind == "exception" else result
            if edge_transfer is not None:
                outgoing = edge_transfer(graph.blocks[i], kind, outgoing)
                if outgoing is None:
                    continue
            joined = outgoing if j not in states else merge(states[j], outgoing)
            if j not in states or joined != states[j]:
                states[j] = joined
                if j not in queued:
                    pending.append(j)
                    queued.add(j)
    return states


def join_sets(a, b):
    return {k: a.get(k, frozenset()) | b.get(k, frozenset()) for k in a.keys() | b.keys()}


def reaching_definitions(graph):
    def transfer(block, state):
        result = dict(state)
        if isinstance(block.ast_node, ast.Delete):
            for target in block.ast_node.targets:
                for name in target_names(target):
                    result.pop(name, None)
        for name in definitions(block):
            result[name] = frozenset({block.id})
        return result

    states = forward(graph, {name: frozenset({0}) for name in parameters(graph.owner)}, transfer, join_sets)
    links = [{"name": name, "definition": definition, "use": block.id}
             for block in graph.blocks if block.id in states
             for name in sorted(uses(block)) for definition in sorted(states[block.id].get(name, ()))]
    return links


def unreachable_findings(graph):
    reached = graph.reachable()
    # Report disconnected statements; existing DC102 locations are deduplicated by the engine.
    unreachable = sorted({b.line for b in graph.blocks if b.id not in reached and b.id > 1 and b.kind not in {"loop-bind", "exception-dispatch"}} - {b.line for b in graph.blocks if b.id in reached})
    for line in unreachable:
        yield Finding("DC109", "code", "low", graph.path, line,
                      "Statement not reachable in modeled control flow.",
                      "Review the constant branch or terminating control flow before removing code.", "medium")
