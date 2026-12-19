"""Recognize tail-only corridors with a finite, explicit slot footprint."""
import ast
from dataclasses import dataclass

from .abstract_values import constant


SLOT_LITERAL_TYPES = frozenset({"int", "bool", "str", "bytes", "NoneType"})


@dataclass(frozen=True)
class SlotStore:
    receiver: str
    key: int | bool | str | bytes | None
    argument: str | None = None


@dataclass(frozen=True)
class TailPlan:
    calls: frozenset[int] = frozenset()
    stores: tuple[SlotStore, ...] = ()


def direct_tail_plan(analysis, fn):
    """Find tail sites plus narrowly restricted candidate slot stores.

    No allocations, user truthiness, overloaded operators, cleanup, unknown
    argument evaluation, or work on the result of a recursive call. The
    runtime frames must establish exact builtin receiver identities and
    equal abstract state on the affected slot footprint to cut a cycle.
    A formal parameter is a candidate store value only for the separate
    exact-reference/liveness proof in the heap interpreter.
    """
    args = fn.node.args
    parameters = {n.arg for n in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    sites = set()
    stores = []

    def atom(expr):
        analysis.tick()
        return (isinstance(expr, ast.Constant)
                or isinstance(expr, ast.Name) and expr.id in parameters)

    def literal(node):
        analysis.tick()
        if isinstance(node, ast.Constant):
            value = constant(node.value)
        elif (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
              and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int
              and node.operand.value.bit_length() <= 256):
            value = constant(-node.operand.value)
        else:
            return None
        return value.literal if value.literal is not None and value.literal[0] in SLOT_LITERAL_TYPES else None

    todo = list(fn.node.body)
    while todo:
        analysis.tick()
        stmt = todo.pop()
        if isinstance(stmt, ast.If):
            test = stmt.test
            if not isinstance(test, ast.Constant):
                if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                        and isinstance(test.ops[0], (ast.Is, ast.IsNot))
                        and atom(test.left) and atom(test.comparators[0])):
                    return TailPlan()
            todo.extend(stmt.body)
            todo.extend(stmt.orelse)
        elif isinstance(stmt, ast.Return):
            expr = stmt.value
            if expr is None or atom(expr):
                continue
            if not (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
                    and expr.func.id not in fn.local_names
                    and all(atom(arg) for arg in expr.args)
                    and all(kw.arg is not None and atom(kw.value) for kw in expr.keywords)):
                return TailPlan()
            sites.add(id(expr))
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if not (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                    and target.value.id in parameters):
                return TailPlan()
            rhs = stmt.value
            argument = rhs.id if isinstance(rhs, ast.Name) and rhs.id in parameters else None
            if argument is None and literal(rhs) is None:
                return TailPlan()
            key = literal(target.slice)
            if key is None:
                return TailPlan()
            stores.append(SlotStore(target.value.id, key[1], argument))
        elif not (isinstance(stmt, ast.Pass) or isinstance(stmt, ast.Expr)
                  and isinstance(stmt.value, ast.Constant)):
            return TailPlan()
    return TailPlan(frozenset(sites), tuple(stores))
