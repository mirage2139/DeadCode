"""Small, closed exception model for the object CFG; no runtime introspection."""
import ast

from .abstract_values import MAX_ITEMS, UNKNOWN, binary, compare, constant, known, unary


_PARENTS = {
    "BaseException": None,
    "Exception": "BaseException",
    "ArithmeticError": "Exception",
    "ZeroDivisionError": "ArithmeticError",
    "LookupError": "Exception",
    "IndexError": "LookupError",
    "KeyError": "LookupError",
    "AttributeError": "Exception",
    "NameError": "Exception",
    "UnboundLocalError": "NameError",
    "RuntimeError": "Exception",
    "NotImplementedError": "RuntimeError",
    "AssertionError": "Exception",
    "TypeError": "Exception",
    "ValueError": "Exception",
}
EXCEPTION_BUILTINS = frozenset(_PARENTS)
_SCALARS = frozenset({"NoneType", "bool", "int", "float", "complex", "str", "bytes"})
_NUMBERS = frozenset({"bool", "int", "float", "complex"})


class OpaqueExceptionPath(Exception):
    """The protected transfer could not be established without running user code."""


class Raised(Exception):
    """A proven exception whose class name is in the closed builtin model."""


def matches(exc, node, fn, analysis):
    """Evaluate only stable builtins in an except clause, including a flat tuple."""
    if node is None:
        return True
    types = node.elts if isinstance(node, ast.Tuple) else (node,)
    if len(types) > MAX_ITEMS:
        raise OpaqueExceptionPath
    accepted = set()
    for typ in types:
        analysis.tick()
        if (not isinstance(typ, ast.Name) or typ.id not in EXCEPTION_BUILTINS
                or typ.id not in fn.builtins):
            raise OpaqueExceptionPath
        accepted.add(typ.id)
    while exc is not None:
        if exc in accepted:
            return True
        exc = _PARENTS[exc]
    return False


def explicit_raise(node, fn, analysis):
    """Recognize only builtin classes and constant-argument builtin instances."""
    analysis.tick()
    exc = node.exc
    if isinstance(exc, ast.Call):
        if exc.keywords or len(exc.args) > MAX_ITEMS:
            raise OpaqueExceptionPath
        for arg in exc.args:
            analysis.tick()
            if not isinstance(arg, ast.Constant):
                raise OpaqueExceptionPath
        exc = exc.func
    if (node.cause is not None or not isinstance(exc, ast.Name)
            or exc.id not in EXCEPTION_BUILTINS or exc.id not in fn.builtins):
        raise OpaqueExceptionPath
    return exc.id


class Protected:
    """Check that the ordinary heap evaluator's transfer cannot hide an exception.

    This proof subset is intentionally narrower than ordinary analysis of normal
    results. In particular, no opaque function, descriptor, operator overload,
    arbitrary subscript or open truthiness check may fall through a try block.
    """

    def __init__(self, analysis, env, heap):
        self.analysis, self.env, self.heap = analysis, env, heap

    def scalar(self, value):
        return self.heap.scalar(value)

    def truth(self, value):
        types = self.scalar(value).types
        if not types or not types <= (_SCALARS | {"list", "tuple", "dict"}):
            raise OpaqueExceptionPath

    def slot(self, node, *, store=False):
        receiver = self.expr(node.value)
        key = self.scalar(self.expr(node.slice))
        if key.literal is None:
            raise OpaqueExceptionPath
        record = self.heap.objects.get(getattr(receiver, "identity", None))
        raw = key.literal[1]
        if record is not None and record.precise:
            if record.kind == "dict" and key.literal[0] in {"str", "int", "bool", "NoneType", "bytes"}:
                if store:
                    if raw in record.fields or len(record.fields) < MAX_ITEMS:
                        return UNKNOWN
                else:
                    if raw not in record.fields:
                        raise Raised("KeyError")
                    return record.fields[raw]
            if ((record.kind == "list" or record.kind == "tuple" and not store)
                    and record.items is not None and type(raw) in {int, bool}):
                if not -len(record.items) <= raw < len(record.items):
                    raise Raised("IndexError")
                return record.items[raw]
        raise OpaqueExceptionPath

    def expr(self, node):
        self.analysis.tick()
        if isinstance(node, ast.Constant):
            return constant(node.value)
        if isinstance(node, ast.Name) and node.id in self.env:
            return self.env[node.id]
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= MAX_ITEMS:
            for elt in node.elts:
                self.expr(elt)
            return known("list" if isinstance(node, ast.List) else "tuple")
        if isinstance(node, ast.Dict) and len(node.keys) <= MAX_ITEMS:
            for key, val in zip(node.keys, node.values):
                if key is None:
                    raise OpaqueExceptionPath
                key = self.scalar(self.expr(key))
                if key.literal is None or key.literal[0] not in {"str", "int", "bool", "NoneType", "bytes"}:
                    raise OpaqueExceptionPath
                self.expr(val)
            return known("dict")
        if isinstance(node, ast.Subscript):
            return self.slot(node)
        if isinstance(node, ast.BinOp):
            left = self.scalar(self.expr(node.left))
            right = self.scalar(self.expr(node.right))
            if left.literal is None or right.literal is None:
                raise OpaqueExceptionPath
            a, b = left.literal[0], right.literal[0]
            div = isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod))
            if (div and a in _NUMBERS and b in _NUMBERS and right.literal[1] == 0
                    and ("complex" not in (a, b) or isinstance(node.op, ast.Div))):
                raise Raised("ZeroDivisionError")
            result = binary(node.op, left, right)
        elif isinstance(node, ast.UnaryOp):
            value = self.expr(node.operand)
            if isinstance(node.op, ast.Not):
                self.truth(value)
            result = unary(node.op, self.scalar(value))
        elif isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.expr(node.left)
            right = self.expr(node.comparators[0])
            if isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                return known("bool")
            left, right = self.scalar(left), self.scalar(right)
            if left.literal is None or right.literal is None:
                raise OpaqueExceptionPath
            result = compare(node.ops[0], left, right)
        else:
            raise OpaqueExceptionPath
        if result == UNKNOWN:
            raise OpaqueExceptionPath
        return result

    def stmt(self, node):
        if isinstance(node, (ast.Expr, ast.Return)):
            if node.value is not None:
                self.expr(node.value)
        elif isinstance(node, (ast.If, ast.While)):
            self.truth(self.expr(node.test))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            # Assignment evaluates the RHS before any target; avoid partial or
            # chained writes whose evaluation would change later targets.
            self.expr(node.value)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) != 1:
                raise OpaqueExceptionPath
            target = targets[0]
            if isinstance(target, ast.Subscript):
                self.slot(target, store=True)
            elif not isinstance(target, ast.Name):
                raise OpaqueExceptionPath
        else:
            raise OpaqueExceptionPath
