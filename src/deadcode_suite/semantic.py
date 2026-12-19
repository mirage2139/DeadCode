"""Experimental, bounded abstract interpretation of Python function return values.

Never imports or executes scanned code. Unknown values absorb joins; unsupported
control flow widens the entire function result rather than guessing a type.
"""
import ast
from collections import Counter
from dataclasses import dataclass
from .resolution import global_bindings, module_name, lexical_nodes


@dataclass(frozen=True)
class Value:
    types: frozenset[str] | None = None
    literal: tuple[str, object] | None = None

    def join(self, other):
        if self.types is None or other.types is None:
            return UNKNOWN
        types = self.types | other.types
        return Value(types, self.literal if self.literal == other.literal else None)


UNKNOWN = Value()


def known(name):
    return Value(frozenset({name}))


def constant(value):
    name = type(value).__name__
    if type(value) in (bool, int, float, str, bytes, type(None)):
        # Cap literal storage; only small immutable scalar constants are retained.
        if (type(value) in (str, bytes) and len(value) > 256 or
                type(value) is int and value.bit_length() > 256):
            return known(name)
        return Value(frozenset({name}), (name, value))
    return UNKNOWN


def join_all(values):
    result = None
    for value in values:
        result = value if result is None else result.join(value)
    return UNKNOWN if result is None else result


def truth(value):
    if value.literal is not None:
        return bool(value.literal[1])
    return None


@dataclass
class Function:
    source: object
    node: ast.FunctionDef
    bindings: dict
    local_names: set


class Semantic:
    def __init__(self, sources, *, budget=5000, depth=8):
        if budget < 1 or depth < 1:
            raise ValueError("positive semantic limits required")
        self.budget = budget
        self.depth = depth
        self.functions = {}
        self.memo = {}
        self.active = set()
        self.steps = 0
        self.limited = False
        counts = Counter(module_name(s.path) for s in sources)
        for source in sources:
            name = module_name(source.path)
            if not name or counts[name] != 1:
                continue
            candidates = {f"{name}:{n.name}": n for n in source.tree.body
                          if isinstance(n, ast.FunctionDef) and not n.decorator_list}
            bindings = global_bindings(name, source, candidates)
            for key, node in candidates.items():
                if bindings.get(node.name) != f"{name}.{node.name}":
                    continue
                args = node.args
                names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
                if args.vararg:
                    names.add(args.vararg.arg)
                if args.kwarg:
                    names.add(args.kwarg.arg)
                for child in lexical_nodes(node.body):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        names.add(child.id)
                    elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        names.add(child.name)
                    elif isinstance(child, (ast.Import, ast.ImportFrom)):
                        names.update(a.asname or a.name.split(".")[0] for a in child.names)
                self.functions[key] = Function(source, node, bindings, names)

    def tick(self):
        self.steps += 1
        if self.steps > self.budget:
            self.limited = True
            raise BudgetExceeded

    def call(self, key, values, depth=0, keywords=None):
        if depth >= self.depth:
            self.limited = True
            return UNKNOWN
        fn = self.functions.get(key)
        if fn is None:
            return UNKNOWN
        args = fn.node.args
        positional = (*args.posonlyargs, *args.args)
        if args.vararg or args.kwarg or len(values) > len(positional):
            return UNKNOWN
        names = [a.arg for a in positional]
        env = dict(zip(names, values))
        for name, value in (keywords or {}).items():
            if name in env or name in {a.arg for a in args.posonlyargs}:
                return UNKNOWN
            if name not in names and name not in {a.arg for a in args.kwonlyargs}:
                return UNKNOWN
            env[name] = value
        defaults = dict(zip(names[len(names)-len(args.defaults):], args.defaults))
        defaults.update((a.arg, default) for a, default in zip(args.kwonlyargs, args.kw_defaults)
                        if default is not None)
        for name in (*names, *(a.arg for a in args.kwonlyargs)):
            if name not in env:
                if name not in defaults:
                    return UNKNOWN
                # Defaults execute in the defining module: only constants are modeled.
                default = defaults[name]
                env[name] = constant(default.value) if isinstance(default, ast.Constant) else UNKNOWN
        cache_key = (key, tuple(sorted(env.items())))
        if cache_key in self.memo:
            return self.memo[cache_key]
        if cache_key in self.active:
            self.limited = True
            return UNKNOWN
        self.active.add(cache_key)
        try:
            returns, pending = self.block(fn.node.body, env, fn, depth)
            if pending is not None:
                returns.append(constant(None))
            result = join_all(returns)
        except (BudgetExceeded, RecursionError):
            self.limited = True
            result = UNKNOWN
        finally:
            self.active.remove(cache_key)
        self.memo[cache_key] = result
        return result

    def expression(self, node, env, fn, depth):
        self.tick()
        if isinstance(node, ast.Constant):
            return constant(node.value)
        if isinstance(node, ast.Name):
            return env.get(node.id, UNKNOWN)
        if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.Tuple)):
            return known(type(node).__name__.lower())
        if isinstance(node, ast.IfExp):
            condition = truth(self.expression(node.test, env, fn, depth))
            if condition is not None:
                return self.expression(node.body if condition else node.orelse, env, fn, depth)
            return self.expression(node.body, env, fn, depth).join(
                self.expression(node.orelse, env, fn, depth))
        if isinstance(node, ast.BoolOp):
            result = self.expression(node.values[0], env, fn, depth)
            for operand in node.values[1:]:
                condition = truth(result)
                if condition is not None:
                    if condition == isinstance(node.op, ast.Or):
                        return result
                    result = self.expression(operand, env, fn, depth)
                else:
                    # Unknown short-circuit result may be the previous operand.
                    result = result.join(self.expression(operand, env, fn, depth))
            return result
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = truth(self.expression(node.operand, env, fn, depth))
            return known("bool") if value is None else constant(not value)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left = self.expression(node.left, env, fn, depth)
            right = self.expression(node.comparators[0], env, fn, depth)
            if (left.literal is not None and right.literal is not None
                    and isinstance(node.ops[0], (ast.Eq, ast.NotEq))):
                equal = left.literal[1] == right.literal[1]
                return constant(not equal if isinstance(node.ops[0], ast.NotEq) else equal)
            if isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                if left.literal is not None and right.literal is not None:
                    a, b = left.literal[1], right.literal[1]
                    if a is None or b is None or type(a) is bool or type(b) is bool:
                        equal = a is b
                        return constant(equal if isinstance(node.ops[0], ast.Is) else not equal)
                return known("bool")
            # User-defined rich comparison can return a non-boolean value.
            return UNKNOWN
        if isinstance(node, ast.BinOp):
            left = self.expression(node.left, env, fn, depth)
            right = self.expression(node.right, env, fn, depth)
            if left.types == right.types == frozenset({"int"}) and isinstance(
                    node.op, (ast.Add, ast.Sub, ast.Mult)):
                if left.literal is not None and right.literal is not None:
                    a, b = left.literal[1], right.literal[1]
                    return constant(a+b if isinstance(node.op, ast.Add) else
                                    a-b if isinstance(node.op, ast.Sub) else a*b)
                return known("int")
            if left.types == right.types == frozenset({"str"}) and isinstance(node.op, ast.Add):
                return known("str")
            return UNKNOWN
        if isinstance(node, ast.Call) and all(k.arg is not None for k in node.keywords) and not any(
                isinstance(a, ast.Starred) for a in node.args):
            target = node.func
            parts = []
            while isinstance(target, ast.Attribute):
                parts.append(target.attr)
                target = target.value
            if (isinstance(target, ast.Name) and target.id not in fn.local_names
                    and target.id in fn.bindings):
                dotted = ".".join([fn.bindings[target.id], *reversed(parts)])
                module, _, name = dotted.rpartition(".")
                values = [self.expression(a, env, fn, depth) for a in node.args]
                keywords = {kw.arg: self.expression(kw.value, env, fn, depth) for kw in node.keywords}
                if len(keywords) != len(node.keywords):
                    return UNKNOWN
                return self.call(f"{module}:{name}", values, depth+1, keywords)
        return UNKNOWN

    @staticmethod
    def refine(test, env, taken):
        """Narrow singleton identity checks; never call user-defined equality."""
        if (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Is, ast.IsNot))):
            a, b = test.left, test.comparators[0]
            if isinstance(b, ast.Name):
                a, b = b, a
            if (isinstance(a, ast.Name) and a.id in env and isinstance(b, ast.Constant)
                    and (b.value is None or type(b.value) is bool)):
                positive = taken == isinstance(test.ops[0], ast.Is)
                if positive:
                    env[a.id] = constant(b.value)
                elif b.value is None and env[a.id].types is not None:
                    types = env[a.id].types - {"NoneType"}
                    if types:
                        env[a.id] = Value(types)
        return env

    def block(self, body, env, fn, depth):
        returns = []
        for index, node in enumerate(body):
            self.tick()
            if isinstance(node, ast.Return):
                returns.append(constant(None) if node.value is None else
                               self.expression(node.value, env, fn, depth))
                return returns, None
            if isinstance(node, ast.Raise):
                return returns, None
            if isinstance(node, ast.Pass):
                continue
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if node.value is None or not all(isinstance(t, ast.Name) for t in targets):
                    return [UNKNOWN], None
                value = self.expression(node.value, env, fn, depth)
                for target in targets:
                    env[target.id] = value
                continue
            if isinstance(node, ast.If):
                condition = truth(self.expression(node.test, env, fn, depth))
                branches = [(True, node.body), (False, node.orelse)] if condition is None else [
                    (condition, node.body if condition else node.orelse)]
                # Continue each feasible branch separately to preserve
                # correlations between assignments. The shared step budget
                # prevents exponential expansion from becoming unbounded.
                pending = []
                continuation = body[index+1:]
                for taken, branch in branches:
                    state_in = self.refine(node.test, dict(env), taken)
                    values, state = self.block([*branch, *continuation], state_in, fn, depth)
                    returns.extend(values)
                    if state is not None:
                        pending.append(state)
                if not pending:
                    return returns, None
                keys = set().union(*(s.keys() for s in pending))
                return returns, {k: join_all(s.get(k, UNKNOWN) for s in pending) for k in keys}
            # Loops, mutation, imports, global/nonlocal, exceptions and nested
            # definitions are currently outside the supported transfer functions.
            return [UNKNOWN], None
        return returns, env

    def report(self):
        rows = []
        for key, fn in sorted(self.functions.items()):
            args = fn.node.args
            value = self.call(key, [UNKNOWN] * len((*args.posonlyargs, *args.args)),
                              keywords={a.arg: UNKNOWN for a in args.kwonlyargs})
            rows.append({"function": key, "path": fn.source.path, "line": fn.node.lineno,
                         "return_types": sorted(value.types) if value.types is not None else None})
        return {"functions": rows, "steps": self.steps, "budget_exhausted": self.limited,
                "experimental": True}


class BudgetExceeded(Exception):
    pass
