"""Statement-level control flow and reaching definitions, without execution."""
import ast
from collections import deque
from dataclasses import dataclass, field

from .discovery import Source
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
                                      Block(1, getattr(owner, "end_lineno", 1) or 1, "exit")], [], owner)

    def node(self, stmt, kind=None):
        idx = len(self.graph.blocks)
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

    def sequence(self, body, follow, loop=None):
        for stmt in reversed(body):
            node = self.node(stmt)
            if isinstance(stmt, ast.If):
                self.branch(stmt.test, node, self.sequence(stmt.body, follow, loop),
                            self.sequence(stmt.orelse, follow, loop))
            elif isinstance(stmt, ast.While):
                otherwise = self.sequence(stmt.orelse, follow, loop)
                body_start = self.sequence(stmt.body, node, (follow, node))
                self.branch(stmt.test, node, body_start, otherwise)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                otherwise = self.sequence(stmt.orelse, follow, loop)
                bind = self.node(stmt, "loop-bind")
                self.edge(node, bind, "iterate")
                self.edge(node, otherwise, "exhausted")
                self.edge(bind, self.sequence(stmt.body, node, (follow, node)))
            elif isinstance(stmt, (ast.Return, ast.Raise)):
                self.edge(node, 1, "return" if isinstance(stmt, ast.Return) else "raise")
            elif isinstance(stmt, (ast.Break, ast.Continue)):
                self.edge(node, loop[0 if isinstance(stmt, ast.Break) else 1] if loop else 1,
                          "break" if isinstance(stmt, ast.Break) else "continue")
            else:
                # Exceptions, with and match have unmodeled interiors; fall through conservatively.
                if isinstance(stmt, (ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.Match)):
                    self.graph.blocks[node].kind = "opaque-" + type(stmt).__name__
                    # An opaque body can contain a loop break or continue.
                    if loop:
                        self.edge(node, loop[0], "possible-break")
                        self.edge(node, loop[1], "possible-continue")
                self.edge(node, follow)
            follow = node
        return follow

    def build(self):
        self.edge(0, self.sequence(self.graph.owner.body, 1))
        return self.graph


def build_cfgs(source: Source):
    graphs = [Builder(source.path, "<module>", source.tree).build()]
    for node in ast.walk(source.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            graphs.append(Builder(source.path, f"{node.name}@{node.lineno}", node).build())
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


def forward(graph, initial, transfer, merge, limit=50000):
    """Finite monotone worklist over reachable blocks. Limit signals incompleteness."""
    states = {0: initial}
    pending, queued = deque([0]), {0}
    successors = graph.successors()
    count = 0
    while pending:
        i = pending.popleft()
        queued.remove(i)
        count += 1
        if count > limit:
            raise ValueError("data-flow worklist budget exceeded")
        result = transfer(graph.blocks[i], states[i])
        for j in successors[i]:
            joined = result if j not in states else merge(states[j], result)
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
    unreachable = sorted({b.line for b in graph.blocks if b.id not in reached and b.id > 1 and b.kind != "loop-bind"})
    for line in unreachable:
        yield Finding("DC109", "code", "low", graph.path, line,
                      "Statement not reachable in modeled control flow.",
                      "Review the constant branch or terminating control flow before removing code.", "medium")
