"""Path-sensitive heap transfers over the shared statement CFG.

The worklist enumerates bounded abstract paths; it is deliberately not a
fixed-point solver for unbounded cycles. Unsupported blocks end a path with
unknown effects. Nothing here executes target code.
"""
import ast
from dataclasses import dataclass

from .abstract_values import UNKNOWN, constant, truth
from .flow import Builder


@dataclass
class Program:
    blocks: list
    edges: dict
    iterable_headers: dict
    break_headers: dict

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

            find_breaks(fn.node.body)
        return cls(graph.blocks, edges, iterable_headers, break_headers)


def run(analysis, program, env, heap, fn, depth):
    """Maintain distinct env/heap states until a call's return join."""
    pending = [(0, env, heap, {})]
    outcomes = []
    observe = analysis.observe if analysis.flow_edges is not None else None
    while pending:
        block_id, env, heap, loops = pending.pop()
        block = program.blocks[block_id]
        if block_id == 1:  # implicit normal return
            outcomes.append((constant(None), heap))
            continue
        node = block.ast_node
        edges = program.edges[block_id]
        if block_id != 0:
            analysis.tick()
        if block_id == 0:
            pass
        elif isinstance(node, ast.Return):
            result = constant(None) if node.value is None else analysis.expr(node.value, env, heap, fn, depth)
            if observe:
                for label, dest in edges:
                    if label == "return":
                        observe(fn.key, block, program.blocks[dest], label)
            outcomes.append((result, heap))
            continue
        elif isinstance(node, (ast.If, ast.While)):
            cond = truth(heap.scalar(analysis.expr(node.test, env, heap, fn, depth)))
            if isinstance(node, ast.While):
                # Allow the final false test after exactly 32 body executions.
                seen = loops.get(block_id, 0)
                if cond is not False and seen >= 32:
                    analysis.limit("loop-iterations")
            candidates = [(label, dest) for label, dest in edges
                          if label in ("true", "false") and (cond is None or (label == "true") is cond)]
            if len(candidates) > 1:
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
                pending.append((dest, narrowed, heap.clone() if has_sibling else heap, next_loops))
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
                        outcomes.append((analysis.unknown_effect(heap), heap))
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
                pending.append((dest, env, heap, loops))
                continue
        elif isinstance(node, ast.Break):
            header = program.break_headers.get(id(node))
            if header in loops:
                loops = loops.copy()
                del loops[header]
        elif isinstance(node, (ast.Continue, ast.Pass)):
            pass
        elif isinstance(node, ast.Expr):
            analysis.expr(node.value, env, heap, fn, depth)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = analysis.expr(node.value, env, heap, fn, depth)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if not all(analysis.assign(t, value, env, heap, fn, depth) for t in targets):
                outcomes.append((UNKNOWN, heap))
                continue
        else:
            outcomes.append((analysis.unknown_effect(heap), heap))
            continue
        if len(edges) != 1:
            # Unknown or synthetic multi-way effects must not silently fall through.
            outcomes.append((analysis.unknown_effect(heap), heap))
            continue
        label, dest = edges[0]
        if observe:
            observe(fn.key, block, program.blocks[dest], label)
        pending.append((dest, env, heap, loops))
    return outcomes
