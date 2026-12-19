"""Experimental, bounded abstract interpretation of Python function return values.

Never imports or executes scanned code. Unknown values absorb joins; unsupported
control flow widens the entire function result rather than guessing a type.
"""
import ast
from collections import Counter
from dataclasses import dataclass
from .resolution import (global_bindings, module_name, lexical_nodes, transparent_functions,
                         importable_modules, literal_import)


from .abstract_values import (Value, UNKNOWN, BOTTOM, known, constant, join_all, truth,
                              tuple_value, binary, unary, compare, subscript, MAX_ITEMS)


@dataclass
class Function:
    key: str
    source: object
    node: ast.FunctionDef
    bindings: dict
    local_names: set
    builtin_names: set
    kind: str


_BUILTINS = ("len", "range", "isinstance", "int", "str", "bool", "float",
             "bytes", "tuple", "list", "set", "dict")


def lexical_facts(source):
    """Use compiler scopes to cover implicit bindings and global writes."""
    try:
        table = source.lexical_table
    except (SyntaxError, ValueError):
        return None, {}, set()
    reserved, global_writes = {}, set()
    pending = [table]
    while pending:
        scope = pending.pop()
        pending.extend(scope.get_children())
        local = reserved.setdefault((scope.get_name(), scope.get_lineno()), set())
        for symbol in scope.get_symbols():
            if not symbol.is_global():
                local.add(symbol.get_name())
            elif symbol.is_declared_global() and (
                    symbol.is_assigned() or symbol.is_imported()):
                global_writes.add(symbol.get_name())
    return table, reserved, global_writes


class Semantic:
    def __init__(self, sources, *, budget=5000, depth=8):
        if budget < 1 or depth < 1:
            raise ValueError("positive semantic limits required")
        self.budget = budget
        self.depth = depth
        self.functions = {}
        self.memo = {}
        self.active = set()
        self.stack = []
        self.dependents = {}
        self.approximation = {}
        self.cycles = set()
        self.observed_calls = set()
        self.steps = 0
        self.limited = False
        self.limit_reasons = set()
        counts = Counter(module_name(s.path) for s in sources)
        self.importable = importable_modules(counts, sources)
        lexical = {s.path: lexical_facts(s) for s in sources}
        self.volatile_targets = {
            f"{module_name(s.path)}:{name}"
            for s in sources for name in lexical[s.path][2]
        }
        from .points import index_classes, qualified
        self.class_index = index_classes(sources)
        modified = set()
        class_keys = {cls.rpartition(".")[0]+":"+cls.rpartition(".")[2]: None
                      for cls in self.class_index.classes}
        for source in sources:
            bindings = global_bindings(module_name(source.path), source, class_keys)
            for item in lexical_nodes(source.tree.body):
                if isinstance(item, ast.Attribute) and isinstance(item.ctx, (ast.Store, ast.Del)):
                    owner = qualified(item.value, bindings)
                    if owner in self.class_index.classes:
                        modified.add(owner)
        # Exact nominal receiver inference initially supports only plain class
        # bodies and implicit object construction. Reuse the existing C3 MRO.
        simple = set()
        for cls, (source, node) in self.class_index.classes.items():
            if cls in modified or cls != f"{module_name(source.path)}.{node.name}":
                continue
            if any(not (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass))
                        or isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant)
                        and isinstance(item.value.value, str)) for item in node.body):
                continue
            if any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and (item.decorator_list or item.name.startswith("__"))
                   for item in node.body):
                continue
            # Explicit attribute mutation can change dispatch; omit this class
            # family instead of assuming immutable methods.
            if any(isinstance(item, ast.Attribute) and isinstance(item.ctx, (ast.Store, ast.Del))
                   for item in ast.walk(node)):
                continue
            simple.add(cls)
        self.classes = {cls for cls in simple if set(self.class_index.mro[cls]) <= simple}
        for source in sources:
            name = module_name(source.path)
            if not name or counts[name] != 1:
                continue
            candidates = transparent_functions(source, name, include_async=True)
            class_bindings = {f"{name}:{cls.rsplit('.',1)[1]}": None for cls in self.classes
                              if cls.rpartition(".")[0] == name}
            bindings = global_bindings(name, source, {**candidates, **class_bindings})
            table, reserved, global_writes = lexical[source.path]
            safe_bindings = ({k: v for k, v in bindings.items() if k not in global_writes}
                             if table is not None else {})
            methods = {key: node for key, (owner_source, node, cls) in self.class_index.methods.items()
                       if owner_source is source and cls in self.classes}
            for key, node in {**candidates, **methods}.items():
                if key not in methods and bindings.get(node.name) != f"{name}.{node.name}":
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
                names.update(reserved.get((node.name, node.lineno), ()))
                # Wildcard imports and assignments in other scopes can replace a builtin.
                builtins = set()
                if table is not None and not any(
                        isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
                        for n in lexical_nodes(source.tree.body)):
                    for candidate in _BUILTINS:
                        if candidate in names or candidate in global_writes:
                            continue
                        try:
                            symbol = table.lookup(candidate)
                        except KeyError:
                            builtins.add(candidate)
                        else:
                            if not (symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace()):
                                builtins.add(candidate)
                generator = any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in lexical_nodes(node.body))
                kind = ("async_generator" if generator else "coroutine") if isinstance(node, ast.AsyncFunctionDef) else ("generator" if generator else "function")
                self.functions[key] = Function(key, source, node, safe_bindings, names, builtins, kind)

    def limit(self, reason):
        self.limited = True
        self.limit_reasons.add(reason)

    def tick(self):
        if self.steps >= self.budget:
            self.limit("step-budget")
            raise BudgetExceeded
        self.steps += 1

    def call(self, key, values, depth=0, keywords=None, *, awaited=False):
        if any(value == BOTTOM for value in values) or any(value == BOTTOM for value in (keywords or {}).values()):
            return BOTTOM
        if depth >= self.depth:
            self.limit("call-depth")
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
        if fn.kind != "function":
            if not awaited:
                return known(fn.kind)
            if fn.kind != "coroutine":
                return UNKNOWN
        elif awaited:
            return UNKNOWN
        cache_key = (key, tuple(sorted(env.items())), awaited)
        if self.stack:
            self.dependents.setdefault(cache_key, set()).add(self.stack[-1])
        if cache_key in self.memo:
            return self.memo[cache_key]
        if cache_key in self.active:
            self.cycles.add(cache_key)
            return self.approximation.get(cache_key, BOTTOM)
        self.active.add(cache_key)
        self.stack.append(cache_key)
        try:
            returns, pending = self.block(fn.node.body, env, fn, depth)
            if pending is not None:
                returns.append(constant(None))
            result = join_all(returns)
        except BudgetExceeded:
            result = UNKNOWN
        except RecursionError:
            self.limit("python-recursion")
            result = UNKNOWN
        finally:
            self.stack.pop()
            self.active.remove(cache_key)
        if cache_key in self.approximation:
            result = self.approximation[cache_key].join(result)
        self.memo[cache_key] = result
        return result

    def expression(self, node, env, fn, depth):
        self.tick()
        if isinstance(node, ast.Constant):
            return constant(node.value)
        if isinstance(node, ast.Name):
            return env.get(node.id, UNKNOWN)
        if isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    if self.expression(part.value, env, fn, depth) == BOTTOM:
                        return BOTTOM
                    if part.format_spec and self.expression(part.format_spec, env, fn, depth) == BOTTOM:
                        return BOTTOM
            return known("str")
        if isinstance(node, ast.Tuple):
            if len(node.elts) <= MAX_ITEMS and not any(isinstance(e, ast.Starred) for e in node.elts):
                return tuple_value([self.expression(e, env, fn, depth) for e in node.elts])
            return known("tuple")
        if isinstance(node, (ast.List, ast.Dict, ast.Set)):
            children = [*node.keys, *node.values] if isinstance(node, ast.Dict) else node.elts
            for child in children:
                if child is not None and self.expression(child, env, fn, depth) == BOTTOM:
                    return BOTTOM
            return known(type(node).__name__.lower())
        if isinstance(node, ast.Subscript):
            return subscript(self.expression(node.value, env, fn, depth),
                             self.expression(node.slice, env, fn, depth))
        if isinstance(node, ast.IfExp):
            tested = self.expression(node.test, env, fn, depth)
            if tested == BOTTOM:
                return BOTTOM
            condition = truth(tested)
            if condition is not None:
                return self.expression(node.body if condition else node.orelse, env, fn, depth)
            return self.expression(node.body, env, fn, depth).join(
                self.expression(node.orelse, env, fn, depth))
        if isinstance(node, ast.BoolOp):
            result = self.expression(node.values[0], env, fn, depth)
            for operand in node.values[1:]:
                if result == BOTTOM:
                    return BOTTOM
                condition = truth(result)
                if condition is not None:
                    if condition == isinstance(node.op, ast.Or):
                        return result
                    result = self.expression(operand, env, fn, depth)
                else:
                    # Unknown short-circuit result may be the previous operand.
                    result = result.join(self.expression(operand, env, fn, depth))
            return result
        if isinstance(node, ast.UnaryOp):
            return unary(node.op, self.expression(node.operand, env, fn, depth))
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            return compare(node.ops[0], self.expression(node.left, env, fn, depth),
                           self.expression(node.comparators[0], env, fn, depth))
        if isinstance(node, ast.BinOp):
            return binary(node.op, self.expression(node.left, env, fn, depth),
                          self.expression(node.right, env, fn, depth))
        if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
            return self.call_expression(node.value, env, fn, depth, awaited=True)
        if isinstance(node, ast.Call):
            return self.call_expression(node, env, fn, depth)
        return UNKNOWN

    def call_expression(self, node, env, fn, depth, *, awaited=False):
        if isinstance(node, ast.Call) and all(k.arg is not None for k in node.keywords) and not any(
                isinstance(a, ast.Starred) for a in node.args):
            target = node.func
            if (not awaited and isinstance(target, ast.Name) and target.id in fn.builtin_names
                    and target.id == "len" and len(node.args) == 1 and not node.keywords):
                value = self.expression(node.args[0], env, fn, depth)
                if value == BOTTOM:
                    return BOTTOM
                if value.items is not None:
                    return constant(len(value.items))
                if value.literal is not None and value.literal[0] in {"str", "bytes"}:
                    return constant(len(value.literal[1]))
                if value.types is not None and value.types <= {"tuple", "list", "set", "dict", "str", "bytes"}:
                    return known("int")
                return UNKNOWN
            if (not awaited and isinstance(target, ast.Name) and target.id == "isinstance"
                    and target.id in fn.builtin_names and len(node.args) == 2 and not node.keywords):
                value = self.expression(node.args[0], env, fn, depth)
                if value == BOTTOM:
                    return BOTTOM
                classes = node.args[1].elts if isinstance(node.args[1], ast.Tuple) else [node.args[1]]
                if all(isinstance(c, ast.Name) and c.id in fn.builtin_names
                       and c.id in {"int","str","bool","float","bytes","tuple","list","set","dict"} for c in classes):
                    names = {c.id for c in classes}
                    if "int" in names:
                        names.add("bool")
                    if value.types is not None:
                        if value.types <= names:
                            return constant(True)
                        if not value.types & names:
                            return constant(False)
                    return known("bool")
                return UNKNOWN
            # Known receiver inference uses the same class/MRO index as the
            # may-call graph. No dispatch for unknown receiver objects.
            if isinstance(target, ast.Attribute):
                imported = literal_import(target.value, fn, self.importable)
                if imported:
                    callee = f"{imported}:{target.attr}"
                    if callee not in self.functions or callee in self.volatile_targets:
                        return UNKNOWN
                    values = [self.expression(a, env, fn, depth) for a in node.args]
                    keywords = {kw.arg: self.expression(kw.value, env, fn, depth) for kw in node.keywords}
                    if len(keywords) != len(node.keywords):
                        return UNKNOWN
                    if all(v != BOTTOM for v in (*values, *keywords.values())):
                        self.observed_calls.add((fn.key, callee, node.lineno))
                    return self.call(callee, values, depth+1, keywords, awaited=awaited)
                receiver = self.expression(target.value, env, fn, depth)
                if receiver == BOTTOM:
                    return BOTTOM
                if receiver.types and receiver.types <= self.classes:
                    values = [self.expression(a, env, fn, depth) for a in node.args]
                    keywords = {kw.arg: self.expression(kw.value, env, fn, depth) for kw in node.keywords}
                    if len(keywords) != len(node.keywords):
                        return UNKNOWN
                    results = []
                    for cls in sorted(receiver.types):
                        callee = self.class_index.method(cls, target.attr)
                        if callee not in self.functions:
                            return UNKNOWN
                        if all(v != BOTTOM for v in (*values, *keywords.values())):
                            self.observed_calls.add((fn.key, callee, node.lineno))
                        results.append(self.call(callee, [known(cls), *values], depth+1, keywords, awaited=awaited))
                    return join_all(results)
            parts = []
            while isinstance(target, ast.Attribute):
                parts.append(target.attr)
                target = target.value
            if (isinstance(target, ast.Name) and target.id not in fn.local_names
                    and target.id in fn.bindings):
                dotted = ".".join([fn.bindings[target.id], *reversed(parts)])
                module, _, name = dotted.rpartition(".")
                if f"{module}:{name}" in self.volatile_targets:
                    return UNKNOWN
                if dotted in self.classes and not node.args and not node.keywords and not awaited:
                    return known(dotted)
                values = [self.expression(a, env, fn, depth) for a in node.args]
                keywords = {kw.arg: self.expression(kw.value, env, fn, depth) for kw in node.keywords}
                if len(keywords) != len(node.keywords):
                    return UNKNOWN
                callee = f"{module}:{name}"
                if callee in self.functions and all(v != BOTTOM for v in (*values, *keywords.values())):
                    self.observed_calls.add((fn.key, callee, node.lineno))
                return self.call(callee, values, depth+1, keywords, awaited=awaited)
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
                elif b.value is None:
                    value = env[a.id]
                    # If None is already excluded, keep the exact literal or
                    # tuple shape instead of reconstructing a type-only value.
                    if value.types is not None and "NoneType" in value.types:
                        types = value.types - {"NoneType"}
                        if types:
                            env[a.id] = Value(types)
        return env

    def bounded_iterable(self, node, env, fn, depth):
        """Only finite immutable snapshots, direct list literals and builtin range."""
        if isinstance(node, ast.List) and len(node.elts) <= MAX_ITEMS and not any(
                isinstance(e, ast.Starred) for e in node.elts):
            return tuple(self.expression(e, env, fn, depth) for e in node.elts)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "range" and "range" in fn.builtin_names
                and 1 <= len(node.args) <= 3 and not node.keywords):
            values = [self.expression(a, env, fn, depth) for a in node.args]
            if all(v.literal is not None and v.literal[0] in {"int", "bool"} for v in values):
                try:
                    items = range(*(v.literal[1] for v in values))
                    if len(items) <= MAX_ITEMS:
                        return tuple(constant(i) for i in items)
                except (ValueError, OverflowError):
                    pass
            return None
        value = self.expression(node, env, fn, depth)
        if value.items is not None:
            return value.items
        if value.literal is not None and value.literal[0] in {"str", "bytes"} and len(value.literal[1]) <= MAX_ITEMS:
            return tuple(constant(i) for i in value.literal[1])
        return None

    @staticmethod
    def assign(target, value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
            return True
        if isinstance(target, (ast.Tuple, ast.List)) and value.items is not None and len(target.elts) == len(value.items):
            return all(Semantic.assign(t, v, env) for t, v in zip(target.elts, value.items))
        return False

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
            if isinstance(node, ast.Try) and node.finalbody and not node.handlers and not node.orelse:
                # An inert cleanup cannot change a pending exception, return,
                # or environment. Preserve the existing branch continuation
                # rather than joining paths at the artificial try boundary.
                for cleanup in node.finalbody:
                    self.tick()
                    if not (isinstance(cleanup, ast.Pass) or
                            isinstance(cleanup, ast.Expr) and isinstance(cleanup.value, ast.Constant)):
                        return [UNKNOWN], None
                values, pending = self.block([*node.body, *body[index+1:]], env, fn, depth)
                returns.extend(values)
                return returns, pending
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if node.value is None:
                    return [UNKNOWN], None
                value = self.expression(node.value, env, fn, depth)
                if value == BOTTOM:
                    return returns, None
                if not all(self.assign(target, value, env) for target in targets):
                    return [UNKNOWN], None
                continue
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                value = binary(node.op, env.get(node.target.id, UNKNOWN),
                               self.expression(node.value, env, fn, depth))
                if value == BOTTOM:
                    return returns, None
                env[node.target.id] = value
                continue
            if isinstance(node, ast.For):
                items = self.bounded_iterable(node.iter, env, fn, depth)
                if items is None:
                    return [UNKNOWN], None
                for item in items:
                    self.tick()
                    if item == BOTTOM:
                        return returns, None
                    if not self.assign(node.target, item, env):
                        return [UNKNOWN], None
                    values, env = self.block(node.body, env, fn, depth)
                    returns.extend(values)
                    if env is None:
                        return returns, None
                values, env = self.block(node.orelse, env, fn, depth)
                returns.extend(values)
                if env is None:
                    return returns, None
                continue
            if isinstance(node, ast.While):
                for _ in range(MAX_ITEMS + 1):
                    tested = self.expression(node.test, env, fn, depth)
                    if tested == BOTTOM:
                        return returns, None
                    condition = truth(tested)
                    if condition is False:
                        break
                    if condition is None:
                        return [UNKNOWN], None
                    values, env = self.block(node.body, env, fn, depth)
                    returns.extend(values)
                    if env is None:
                        return returns, None
                else:
                    self.limit("loop-iterations")
                    return [UNKNOWN], None
                values, env = self.block(node.orelse, env, fn, depth)
                returns.extend(values)
                if env is None:
                    return returns, None
                continue
            if isinstance(node, ast.If):
                tested = self.expression(node.test, env, fn, depth)
                if tested == BOTTOM:
                    return returns, None
                condition = truth(tested)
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
            # General cleanup, exception handling, imports and nested
            # definitions are outside these scalar transfer functions.
            return [UNKNOWN], None
        return returns, env

    def _rows(self):
        rows = []
        for key, fn in sorted(self.functions.items()):
            args = fn.node.args
            value = self.call(key, [UNKNOWN] * len((*args.posonlyargs, *args.args)),
                              keywords={a.arg: UNKNOWN for a in args.kwonlyargs})
            row = {"function": key, "path": fn.source.path, "line": fn.node.lineno,
                   "return_types": sorted(value.types) if value.types else None,
                   "kind": fn.kind}
            if fn.kind == "coroutine":
                awaited = self.call(key, [UNKNOWN] * len((*args.posonlyargs, *args.args)),
                                    keywords={a.arg: UNKNOWN for a in args.kwonlyargs}, awaited=True)
                row["awaited_return_types"] = sorted(awaited.types) if awaited.types else None
            rows.append(row)
        return rows

    def report(self):
        # Re-evaluate contextual summaries until the observed recursive entries
        # stop growing. The same global step/depth limits cover every round.
        rows = []
        rounds = 0
        resolved = 0
        self.memo.clear()
        self.approximation.clear()
        self.dependents.clear()
        self.observed_calls.clear()
        for rounds in range(1, 9):
            self.cycles.clear()
            rows = self._rows()
            if not self.cycles:
                break
            next_approx = dict(self.approximation)
            for key in self.cycles:
                previous = self.approximation.get(key, BOTTOM)
                next_approx[key] = previous.join(self.memo.get(key, UNKNOWN))
            if next_approx == self.approximation:
                resolved = sum(value.types is not None and value != BOTTOM
                               for value in next_approx.values())
                if resolved != len(next_approx):
                    self.limit("recursive-context")
                break
            # Invalidate only recursive entries and contextual callers that
            # depend on them, including mutual recursion. Unrelated summaries
            # retain their memoized results and do not consume the next round.
            changed = {key for key, value in next_approx.items()
                       if self.approximation.get(key) != value}
            pending = list(changed)
            while pending:
                key = pending.pop()
                for caller in self.dependents.get(key, ()):
                    if caller not in changed:
                        changed.add(caller)
                        pending.append(caller)
            for key in changed:
                self.memo.pop(key, None)
            self.approximation = next_approx
            if self.steps >= self.budget:
                self.limit("recursive-context")
                break
        else:
            self.limit("recursive-context")
            self.limit("fixed-point-rounds")
            # An unstable approximation is not a sound completed summary.
            for row in rows:
                row["return_types"] = None
                if "awaited_return_types" in row:
                    row["awaited_return_types"] = None
        return {"functions": rows, "steps": self.steps, "budget_exhausted": self.limited,
                "limit_reasons": sorted(self.limit_reasons), "fixed_point_rounds": rounds,
                "recursive_contexts_resolved": resolved,
                "observed_calls": [{"caller": a, "callee": b, "line": line}
                                   for a, b, line in sorted(self.observed_calls)],
                "experimental": True}


class BudgetExceeded(Exception):
    pass
