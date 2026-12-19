"""Finite builtin-only abstract values. No target object is instantiated."""
import ast
import operator
from dataclasses import dataclass


@dataclass(frozen=True)
class Value:
    types: frozenset[str] | None = None
    literal: tuple[str, object] | None = None
    items: tuple["Value", ...] | None = None

    def join(self, other):
        if self == BOTTOM:
            return other
        if other == BOTTOM:
            return self
        if self.types is None or other.types is None:
            return UNKNOWN
        items = None
        if self.items is not None and other.items is not None and len(self.items) == len(other.items):
            items = tuple(a.join(b) for a, b in zip(self.items, other.items))
        return Value(self.types | other.types,
                     self.literal if self.literal == other.literal else None, items)


UNKNOWN = Value()
BOTTOM = Value(frozenset())  # no normal result in current approximation
MAX_ITEMS = 32


def known(name):
    return Value(frozenset({name}))


def constant(value):
    name = type(value).__name__
    if type(value) in (bool, int, float, str, bytes, type(None), complex):
        if (type(value) in (str, bytes) and len(value) > 256 or
                type(value) is int and value.bit_length() > 256):
            return known(name)
        return Value(frozenset({name}), (name, value))
    return UNKNOWN


def tuple_value(items):
    if any(v == BOTTOM for v in items):
        return BOTTOM
    if len(items) > MAX_ITEMS:
        return known("tuple")
    # Bound expanded shape size, including repeated aliases, before memo hashing.
    pending = list(items)
    count = 0
    while pending:
        value = pending.pop()
        count += 1
        if count > 128:
            return known("tuple")
        if value.items is not None:
            pending.extend(value.items)
    return Value(frozenset({"tuple"}), items=tuple(items))


def join_all(values):
    result = None
    for value in values:
        result = value if result is None else result.join(value)
    return BOTTOM if result is None else result


def truth(value):
    if value.literal is not None:
        return bool(value.literal[1])
    if value.items is not None:
        return bool(value.items)
    return None


NUMERIC = {"bool", "int", "float", "complex"}
INTLIKE = {"bool", "int"}
ARITH = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
         ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
         ast.Mod: operator.mod, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
         ast.BitXor: operator.xor}
ORDER = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
         ast.Eq: operator.eq, ast.NotEq: operator.ne}


def binary(op, left, right):
    if left == BOTTOM or right == BOTTOM:
        return BOTTOM
    if left.types is None or right.types is None:
        return UNKNOWN
    kind = type(op)
    if kind is ast.Add and left.types == right.types == frozenset({"tuple"}):
        if left.items is not None and right.items is not None:
            return tuple_value(left.items + right.items)
        return known("tuple")
    if kind is ast.Add and left.types == right.types and len(left.types) == 1 and left.types <= {"str", "bytes", "list"}:
        if left.literal is not None and right.literal is not None:
            return constant(left.literal[1] + right.literal[1])
        return Value(left.types)
    if kind not in ARITH or not (left.types | right.types) <= NUMERIC:
        return UNKNOWN
    if left.literal is not None and right.literal is not None:
        try:
            return constant(ARITH[kind](left.literal[1], right.literal[1]))
        except (ArithmeticError, TypeError, ValueError):
            return UNKNOWN
    types = set()
    for a in left.types:
        for b in right.types:
            pair = {a, b}
            if kind in (ast.BitAnd, ast.BitOr, ast.BitXor):
                if not pair <= INTLIKE:
                    return UNKNOWN
                types.add("bool" if pair == {"bool"} else "int")
            elif kind in (ast.FloorDiv, ast.Mod) and "complex" in pair:
                return UNKNOWN
            elif "complex" in pair:
                types.add("complex")
            elif kind is ast.Div or "float" in pair:
                types.add("float")
            else:
                types.add("int")
    return Value(frozenset(types))


def unary(op, value):
    if value == BOTTOM:
        return BOTTOM
    if isinstance(op, ast.Not):
        condition = truth(value)
        return known("bool") if condition is None else constant(not condition)
    if value.types is None or not value.types <= NUMERIC:
        return UNKNOWN
    if isinstance(op, ast.Invert) and not value.types <= INTLIKE:
        return UNKNOWN
    operations = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}
    if type(op) not in operations:
        return UNKNOWN
    if value.literal is not None:
        raw = value.literal[1]
        if isinstance(op, ast.Invert) and type(raw) is bool:
            raw = int(raw)  # Python 3.11–3.14 semantics, without host warning
        return constant(operations[type(op)](raw))
    return Value(frozenset("int" if t == "bool" else t for t in value.types))


def compare(op, left, right):
    if left == BOTTOM or right == BOTTOM:
        return BOTTOM
    if isinstance(op, (ast.Is, ast.IsNot)):
        if left.literal is not None and right.literal is not None:
            a, b = left.literal[1], right.literal[1]
            if a is None or b is None or type(a) is bool or type(b) is bool:
                equal = a is b
                return constant(equal if isinstance(op, ast.Is) else not equal)
        if left.types is not None and right.types is not None and not left.types & right.types:
            return constant(isinstance(op, ast.IsNot))
        return known("bool")
    if type(op) not in ORDER:
        return UNKNOWN
    if left.literal is not None and right.literal is not None:
        try:
            return constant(ORDER[type(op)](left.literal[1], right.literal[1]))
        except TypeError:
            return UNKNOWN
    # Unknown/custom rich comparisons need not return a bool.
    if left.types is None or right.types is None:
        return UNKNOWN
    if isinstance(op, (ast.Eq, ast.NotEq)) and (left.types | right.types) <= NUMERIC | {"NoneType", "str", "bytes"}:
        return known("bool")
    return UNKNOWN


def subscript(value, index):
    if value == BOTTOM or index == BOTTOM:
        return BOTTOM
    if index.literal is None or index.literal[0] not in INTLIKE:
        return UNKNOWN
    i = index.literal[1]
    try:
        if value.items is not None:
            return value.items[i]
        if value.literal is not None and value.literal[0] in {"str", "bytes"}:
            return constant(value.literal[1][i])
    except IndexError:
        return UNKNOWN
    return UNKNOWN
