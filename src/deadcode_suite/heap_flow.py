"""Path-sensitive heap transfers over the shared statement CFG.

The worklist enumerates bounded abstract paths; it is deliberately not a
fixed-point solver for unbounded cycles. Unsupported blocks end a path with
unknown effects. Nothing here executes target code.
"""
import ast
from dataclasses import dataclass

from .abstract_values import BOTTOM, UNKNOWN, constant, truth
from .flow import Builder
from .heap_exceptions import OpaqueExceptionPath, Protected, Raised, explicit_raise, matches


@dataclass
class Program:
    blocks: list
    edges: dict
    iterable_headers: dict
    break_headers: dict
    joins: set

    @classmethod
    def from_function(cls, fn):
        graph = Builder(fn.source.path, fn.key, fn.node).build()
        edges = {block.id: [] for block in graph.blocks}
        iterable_headers = {}
        for start, end, label in graph.edges:
            edges[start].append((label, end))
            if label == "iterate":
                iterable_headers[end] = start
        break_headers = {}
        if any(isinstance(block.ast_node, ast.Break) for block in graph.blocks):
            headers = {id(block.ast_node): block.id for block in graph.blocks
                       if isinstance(block.ast_node, (ast.For, ast.While))
                       and block.kind != "loop-bind"}

            def find_breaks(body, owner=None):
                for stmt in body:
                    if isinstance(stmt, ast.Break):
                        break_headers[id(stmt)] = owner
                    elif isinstance(stmt, (ast.For, ast.While)):
                        find_breaks(stmt.body, headers[id(stmt)])
                        # An else suite is already outside the loop it belongs to.
                        find_breaks(stmt.orelse, owner)
                    elif isinstance(stmt, ast.If):
                        find_breaks(stmt.body, owner)
                        find_breaks(stmt.orelse, owner)
                    elif isinstance(stmt, ast.Try) and not stmt.finalbody:
                        find_breaks(stmt.body, owner)
                        find_breaks(stmt.orelse, owner)
                        for handler in stmt.handlers:
                            find_breaks(handler.body, owner)

            find_breaks(fn.node.body)
        seen, joins = set(), set()
        for _, end, _ in graph.edges:
            if end in seen and end != 1:
                joins.add(end)
            seen.add(end)
        return cls(graph.blocks, edges, iterable_headers, break_headers, joins)


def widen_unknown_iterable(analysis, node, env, heap):
    """Continue *conditionally on normal exhaustion*, without guessing a trip count.

    A loop can run zero or many times. Drop every potentially rebound name and
    all heap contents, including aliases passed to unmodelled calls. Do not
    traverse a body with an early return/break via its exhaustion edge. Unknown
    mutable local iterables and non-name/non-call iterator expressions remain
    opaque. The budget charges every AST node examined, not just CFG headers.
    """
    if not (isinstance(node.iter, ast.Call) or
            isinstance(node.iter, ast.Name) and env.get(node.iter.id) == UNKNOWN):
        return False
    # User-defined instances can change nominal type via __class__. Even
    # caller-owned records would be affected by such a mutation.
    if any(record.kind not in {"dict", "list", "tuple"} for record in heap.objects.values()):
        return False
    written = set()
    todo = [node.target, node.iter, *node.body]
    while todo:
        n = todo.pop()
        analysis.tick()
        if isinstance(n, (ast.Break, ast.Return, ast.Yield, ast.YieldFrom,
                          ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                          ast.Lambda, ast.Import, ast.ImportFrom, ast.Global,
                          ast.Nonlocal, ast.Match, ast.TryStar)):
            return False
        if isinstance(n, ast.ExceptHandler) and n.name:
            written.add(n.name)
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            written.add(n.id)
        todo.extend(ast.iter_child_nodes(n))
    # Unknown loop callbacks can replace a live function's implementation.
    # Do not keep callable identities across the widened part of the CFG.
    for name, value in env.items():
        if name in written or heap.scalar(value).types == frozenset({"function"}):
            env[name] = UNKNOWN
    # Include previously unbound locals to prevent a later name lookup
    # from resolving to a global function by mistake.
    for name in written:
        env[name] = UNKNOWN
    heap.invalidate()
    return True


def simple_local_definition(analysis, node):
    """Binding a simple nested function does not execute its body.

    Do not model definition-time code or retain caller bindings which would
    become rewritable closure cells. The object domain checks the body separately.
    """
    args = node.args
    if (node.decorator_list or node.returns or getattr(node, 'type_params', ())
            or any(a.annotation for a in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                         *([args.vararg] if args.vararg else []),
                                         *([args.kwarg] if args.kwarg else [])))
            or any(n is not None and not isinstance(n, ast.Constant)
                   for n in (*args.defaults, *args.kw_defaults))):
        return False
    for child in ast.walk(node):
        analysis.tick()
        if isinstance(child, (ast.Nonlocal, ast.Global)):
            return False
    return True


def run(analysis, program, env, heap, fn, depth):
    """Maintain distinct env/heap states until a call's return join."""
    pending = [(0, env, heap, {}, None)]
    outcomes = []
    observe = analysis.observe if analysis.flow_edges is not None else None
    visited = set()
    uncertain_headers = set()
    while pending:
        block_id, env, heap, loops, error = pending.pop()
        block = program.blocks[block_id]
        # Equivalent incoming paths need only one transfer. Never merge
        # different reference identities, field contents or iteration cursors.
        if (block_id in program.joins and error is None and len(visited) < 256
                and len(env) <= 64 and len(heap.objects) <= 8 and len(loops) <= 8):
            state = (block_id, tuple(env.items()), tuple(loops.items()), heap.signature())
            if state in visited:
                continue
            visited.add(state)
        if block_id == 1:  # implicit normal return
            if error is None:
                analysis.explain("return", "implicit-normal-exit", fn, fn.node, line=block.line)
                outcomes.append((constant(None), heap))
            continue
        node = block.ast_node
        edges = program.edges[block_id]
        if block_id != 0:
            analysis.mark_explain(fn, node)
            analysis.tick()
        exceptional = next((dest for label, dest in edges if label == "exception"), None)
        if exceptional is not None:
            edges = [(label, dest) for label, dest in edges if label != "exception"]
        try:
            if block.kind == "exception-dispatch":
                # Handlers are in source order. The shared graph also includes
                # an unhandled edge, which is not an alternative to a match.
                if error is None:
                    raise OpaqueExceptionPath
                for label, dest in edges:
                    if label == "handler" and matches(error, program.blocks[dest].ast_node.type, fn, analysis):
                        if observe:
                            observe(fn.key, block, program.blocks[dest], label)
                        analysis.explain("flow", "modeled-exception-handler", fn, program.blocks[dest].ast_node)
                        pending.append((dest, env, heap, loops, None))
                        break
                else:
                    dest = next(dest for label, dest in edges if label == "unhandled")
                    if observe:
                        observe(fn.key, block, program.blocks[dest], "unhandled")
                    analysis.explain("flow", "modeled-unhandled-exception", fn, node)
                    pending.append((dest, env, heap, loops, error))
                continue
            if isinstance(node, ast.Raise):
                error = explicit_raise(node, fn, analysis)
                dest = next(dest for label, dest in edges if label == "raise")
                if observe:
                    observe(fn.key, block, program.blocks[dest], "raise")
                pending.append((dest, env, heap, loops, error))
                continue
            if exceptional is not None:
                Protected(analysis, env, heap).stmt(node)
        except Raised as raised:
            # The classifier is read-only and can raise only before a write.
            if observe:
                observe(fn.key, block, program.blocks[exceptional], "exception")
            pending.append((exceptional, env, heap, loops, raised.args[0]))
            continue
        except OpaqueExceptionPath:
            outcomes.append((analysis.unknown_effect(heap, "opaque-exception-path", fn, node), heap))
            continue
        if block_id == 0:
            pass
        elif isinstance(node, ast.Try) and not node.finalbody:
            pass
        elif isinstance(node, ast.ExceptHandler) and node.name is None:
            pass
        elif isinstance(node, ast.Return):
            result = constant(None) if node.value is None else analysis.expr(node.value, env, heap, fn, depth)
            if observe and result != BOTTOM:
                for label, dest in edges:
                    if label == "return":
                        observe(fn.key, block, program.blocks[dest], label)
            if analysis.explanation is not None and result != BOTTOM:
                if heap.scalar(result).types is None:
                    analysis.explain("uncertainty", "unproven-normal-return", fn, node)
                else:
                    analysis.explain("return", "modeled-normal-return", fn, node)
            outcomes.append((result, heap))
            continue
        elif isinstance(node, (ast.If, ast.While)):
            cond = truth(heap.scalar(analysis.expr(node.test, env, heap, fn, depth)))
            if isinstance(node, ast.While):
                if cond is None and len(uncertain_headers) < 64 and len(env) <= 64 and len(heap.objects) <= 8:
                    # The true branch has already seen this exact abstract
                    # state. Its false continuation is also on the worklist.
                    # Exclude only the current while's synthetic visit count.
                    cursor = tuple((k, v) for k, v in loops.items() if k != block_id)
                    header = (block_id, tuple(env.items()), cursor, heap.signature())
                    if header in uncertain_headers:
                        continue
                    uncertain_headers.add(header)
                # Allow the final false test after exactly 32 body executions.
                seen = loops.get(block_id, 0)
                if cond is not False and seen >= 32:
                    analysis.limit("loop-iterations")
            candidates = [(label, dest) for label, dest in edges
                          if label in ("true", "false") and (cond is None or (label == "true") is cond)]
            if len(candidates) > 1:
                analysis.explain("flow", "multiple-possible-branches", fn, node.test)
                analysis.split()
            for index, (label, dest) in enumerate(candidates):
                narrowed = analysis.edge_env(node.test, label == "true", env, heap)
                if narrowed is None:
                    continue
                # Paths on the pending stack own their mutable state; one of them
                # can take ownership of the original without copying it.
                has_sibling = index != len(candidates) - 1
                if has_sibling and narrowed is env:
                    narrowed = env.copy()
                if observe:
                    observe(fn.key, block, program.blocks[dest], label)
                next_loops = loops
                if isinstance(node, ast.While):
                    next_loops = loops.copy()
                    if label == "true":
                        next_loops[block_id] = seen + 1
                    else:
                        next_loops.pop(block_id, None)
                pending.append((dest, narrowed, heap.clone() if has_sibling else heap, next_loops, None))
            continue
        elif isinstance(node, ast.For):
            if block.kind == "loop-bind":
                header = program.iterable_headers[block_id]
                items, index = loops[header]
                if not analysis.assign(node.target, items[index], env, heap, fn, depth):
                    outcomes.append((UNKNOWN, heap))
                    continue
                loops = {**loops, header: (items, index + 1)}
            else:
                cursor = loops.get(block_id)
                if cursor is None:
                    items = analysis.finite_iterable(node.iter, env, heap, fn, depth)
                    if items is None:
                        if widen_unknown_iterable(analysis, node, env, heap):
                            dest = next(dest for edge, dest in edges if edge == "exhausted")
                            if observe:
                                observe(fn.key, block, program.blocks[dest], "may-exhaust")
                            analysis.explain("uncertainty", "loop-exhaustion-widening", fn, node.iter)
                            pending.append((dest, env, heap, loops, None))
                        else:
                            outcomes.append((analysis.unknown_effect(heap, "opaque-iterable", fn, node.iter), heap))
                        continue
                    cursor = items, 0
                label = "iterate" if cursor[1] < len(cursor[0]) else "exhausted"
                loops = loops.copy()
                if label == "iterate":
                    loops[block_id] = cursor
                else:
                    loops.pop(block_id, None)
                dest = next(dest for edge, dest in edges if edge == label)
                if observe:
                    observe(fn.key, block, program.blocks[dest], label)
                pending.append((dest, env, heap, loops, None))
                continue
        elif isinstance(node, ast.Break):
            header = program.break_headers.get(id(node))
            if header in loops:
                loops = loops.copy()
                del loops[header]
        elif isinstance(node, (ast.Continue, ast.Pass)):
            pass
        elif isinstance(node, ast.FunctionDef) and simple_local_definition(analysis, node):
            env[node.name] = analysis.local_function(node)
        elif isinstance(node, ast.Expr):
            analysis.expr(node.value, env, heap, fn, depth)
        elif isinstance(node, ast.AugAssign):
            if not analysis.augment_integer_local(node, env, heap, fn, depth):
                result = analysis.unknown_effect(heap, "opaque-augmented-assignment", fn, node)
                outcomes.append((result, heap))
                continue
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = analysis.expr(node.value, env, heap, fn, depth)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if not all(analysis.assign(t, value, env, heap, fn, depth) for t in targets):
                outcomes.append((UNKNOWN, heap))
                continue
        else:
            outcomes.append((analysis.unknown_effect(heap, "unsupported-statement", fn, node), heap))
            continue
        if len(edges) != 1:
            # Unknown or synthetic multi-way effects must not silently fall through.
            outcomes.append((analysis.unknown_effect(heap, "opaque-cfg-transfer", fn, node), heap))
            continue
        label, dest = edges[0]
        if observe:
            observe(fn.key, block, program.blocks[dest], label)
        pending.append((dest, env, heap, loops, None))
    return outcomes
