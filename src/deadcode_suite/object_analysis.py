"""Experimental field-sensitive, context-sensitive abstract heap analysis.

Only AST data is interpreted. Model allocations are finite identities, never
Python instances of target code. Unknown effects invalidate heap precision.
"""
import ast
from dataclasses import dataclass, field
from collections import Counter, OrderedDict
from .abstract_values import ARITH, Value, UNKNOWN, BOTTOM, MAX_ITEMS, known, constant, join_all, truth, binary, unary, compare
from .resolution import (module_name, global_bindings, lexical_nodes, transparent_functions,
                         importable_modules, literal_import)
from .points import index_classes, qualified
from .heap_flow import Program, run as run_cfg
from .heap_exceptions import EXCEPTION_BUILTINS
from .heap_explain import DEFAULT_EXPLAIN_EVENTS, HeapExplanation
from .heap_recursion import SLOT_LITERAL_TYPES, direct_tail_plan

MAX_FIELDS = 32
MAX_CACHED_CFGS = 64
MAX_RECURSIVE_HEAP_SLOTS = 32
BOOL_TEST_BUILTINS = frozenset({"NoneType", "bool", "int", "float", "complex", "str", "bytes",
                               "list", "tuple", "dict"})
CONTAINER_BUILTINS = frozenset({"len", "range", "tuple", "int"})
OBJECT_BUILTINS = CONTAINER_BUILTINS | EXCEPTION_BUILTINS


def function_creation_nodes(body):
    """Walk a function scope, including expressions creating nested callables.

    A generator expression's outer iterable and a lambda's defaults execute
    in the enclosing frame; the remaining expression belongs to a child scope.
    """
    pending = list(body)
    while pending:
        for node in lexical_nodes([pending.pop()]):
            yield node
            if isinstance(node, ast.Lambda):
                pending.extend(node.args.defaults)
                pending.extend(v for v in node.args.kw_defaults if v is not None)
            elif isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
                pending.append(node.generators[0].iter)


@dataclass(frozen=True)
class Ref:
    identity: int


@dataclass(frozen=True)
class MayRef:
    identities: frozenset


@dataclass(frozen=True)
class CallableRef:
    """Resolved function and optional receiver captured at attribute lookup."""
    key: str
    receiver: Ref | None = None


@dataclass(frozen=True)
class LocalFunction:
    node: ast.FunctionDef
    owner: object


@dataclass(frozen=True)
class IntChoices:
    values: frozenset[int]


@dataclass(frozen=True)
class YieldSequence:
    items: tuple
    creation: ast.Call


def identities(value):
    if isinstance(value, Ref):
        return frozenset({value.identity})
    if isinstance(value, MayRef):
        return value.identities
    return frozenset()


def identity_scalar(value):
    """Erase value-only literals before asking the scalar domain about identity."""
    if value.literal is not None and value.literal[0] not in {"NoneType", "bool"}:
        return Value(value.types)
    return value


def join_values(outcomes):
    values = [value for value, _ in outcomes]
    if all(v == values[0] for v in values):
        return values[0]
    if all(identities(v) for v in values):
        ids = frozenset().union(*(identities(v) for v in values))
        if len(ids) <= MAX_FIELDS:
            return MayRef(ids)
    return join_all(h.scalar(v) for v, h in outcomes)


@dataclass
class Record:
    kind: str
    site: tuple
    fields: dict = field(default_factory=dict)
    items: list | None = None
    precise: bool = True

    def clone(self):
        return Record(self.kind, self.site, dict(self.fields),
                      None if self.items is None else list(self.items), self.precise)


class Heap:
    def __init__(self):
        self.objects = {}

    def signature(self):
        return tuple((identity, record.kind, record.precise, tuple(record.fields.items()),
                      tuple(record.items) if record.items is not None else None)
                     for identity, record in self.objects.items())

    def clone(self):
        other = Heap()
        other.objects = {i:r.clone() for i,r in self.objects.items()}
        return other

    def invalidate(self):
        for record in self.objects.values():
            # Nominal identity survives an unknown effect, contents do not.
            record.fields.clear()
            record.items = None
            record.precise = False

    def scalar(self, value):
        if isinstance(value, IntChoices):
            return known("int")
        if isinstance(value, YieldSequence):
            return known("generator")
        if isinstance(value, LocalFunction):
            return known("function")
        if isinstance(value, CallableRef):
            return known("method" if value.receiver is not None else "function")
        if isinstance(value, Ref):
            record = self.objects.get(value.identity)
            return known(record.kind) if record is not None else UNKNOWN
        if isinstance(value, MayRef):
            return join_all(self.scalar(Ref(i)) for i in value.identities)
        return value

    def merge(self, outcomes):
        """Join alternative heap states. Missing slots become unknown."""
        states = [heap for _, heap in outcomes]
        if not states:
            self.invalidate()
            return UNKNOWN
        result = join_values(outcomes)
        combined = {}
        for ident in set().union(*(h.objects.keys() for h in states)):
            records = [h.objects.get(ident) for h in states]
            existing = next(r for r in records if r is not None)
            if any(r is None or not r.precise for r in records):
                combined[ident] = Record(existing.kind, existing.site, precise=False)
                continue
            # A union of dictionary keys is not a definite dictionary shape.
            # Do not infer an exact length or default lookup from that union.
            if existing.kind == "dict" and any(r.fields.keys() != existing.fields.keys() for r in records):
                combined[ident] = Record(existing.kind, existing.site, precise=False)
                continue
            fields = {}
            keys = set().union(*(r.fields.keys() for r in records))
            for key in keys:
                vals = [r.fields.get(key, UNKNOWN) for r in records]
                fields[key] = join_values(list(zip(vals,states)))
            items = None
            if all(r.items is not None and len(r.items)==len(existing.items or []) for r in records):
                items = []
                for i in range(len(existing.items or [])):
                    vals = [r.items[i] for r in records]
                    items.append(join_values(list(zip(vals,states))))
            combined[ident] = Record(existing.kind, existing.site, fields, items)
        self.objects = combined
        return result


@dataclass
class Function:
    key: str
    source: object
    node: ast.FunctionDef
    bindings: dict
    local_names: set
    builtins: set
    generator: bool


@dataclass(frozen=True)
class TailFrame:
    fn: Function
    env: dict
    site: ast.Call | None
    # run_cfg operates on a clone, leaving the input heap stable until return.
    entry_heap: Heap
    token: object = field(default_factory=object)


class Limit(Exception):
    pass


class ObjectAnalysis:
    def __init__(self, sources, *, budget=50000, depth=10, allocations=5000, branches=256, include_flow=False,
                 include_explain=False, explain_function=None, explain_max_events=DEFAULT_EXPLAIN_EVENTS):
        if min(budget, depth, allocations, branches) < 1:
            raise ValueError("positive object analysis limits required")
        self.budget, self.depth, self.allocations, self.branches = budget, depth, allocations, branches
        self.steps = self.serial = self.splits = 0
        self.limits = set()
        self.current_limits = set()
        self.functions = {}
        self.calls = set()
        self.programs = OrderedDict()
        self.frames = []
        self.active_frames = {}
        self.tail_plans = {}
        self.volatile_targets = set()
        self.flow_edges = set() if include_flow else None
        self.explanation = HeapExplanation(explain_function, explain_max_events) if include_explain else None
        self.class_index = index_classes(sources)
        counts = Counter(module_name(s.path) for s in sources)
        self.importable = importable_modules(counts, sources)
        class_keys = {c.rpartition(".")[0]+":"+c.rpartition(".")[2]: None for c in self.class_index.classes}
        self.classes = set()
        self.properties = {}
        modified = set()
        modules = {}
        for source in sources:
            mod = module_name(source.path)
            lexical = tuple(lexical_nodes(source.tree.body))
            bindings = global_bindings(mod, source, class_keys, lexical=lexical)
            wildcard = False
            for node in lexical:
                if isinstance(node, ast.Attribute) and isinstance(node.ctx,(ast.Store,ast.Del)):
                    owner = qualified(node.value,bindings)
                    if owner in self.class_index.classes:
                        modified.add(owner)
                elif isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                    wildcard = True
            if mod and counts[mod] == 1:
                direct = transparent_functions(source, mod)
                bindings = global_bindings(mod, source, {**direct, **class_keys}, lexical=lexical)
                modules[source.path] = (mod, direct, bindings, wildcard)
        for cls,(source,node) in self.class_index.classes.items():
            if cls in modified or cls != f"{module_name(source.path)}.{node.name}":
                continue
            if any(not (isinstance(n,(ast.FunctionDef,ast.Pass)) or
                        isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str))
                   for n in node.body):
                continue
            methods = [n for n in node.body if isinstance(n, ast.FunctionDef)]
            if any(n.name.startswith("__") and n.name != "__init__" for n in methods):
                continue
            decorated = [n for n in methods if n.decorator_list]
            if decorated:
                # Only a unique, unshadowed builtin getter. Never infer setter,
                # custom descriptor or decorator-stack behavior.
                names = Counter(n.name for n in methods)
                if (source.path not in modules or modules[source.path][3] or "property" in names
                        or "property" in source.lexical_table.get_identifiers()
                        or any(names[n.name] != 1 or n.name == "__init__" or len(n.decorator_list) != 1
                               or not isinstance(n.decorator_list[0], ast.Name)
                               or n.decorator_list[0].id != "property" for n in decorated)):
                    continue
                self.properties.update({f"{cls}:{n.name}": n for n in decorated})
            self.classes.add(cls)
        self.classes = {c for c in self.classes if set(self.class_index.mro[c]) <= self.classes}
        for source in sources:
            if source.path not in modules:
                continue
            mod, direct, bindings, wildcard = modules[source.path]
            reserved, mutated_globals = {}, set()
            scopes = [source.lexical_table]
            tracked = OBJECT_BUILTINS | bindings.keys()
            while scopes:
                scope = scopes.pop()
                scopes.extend(scope.get_children())
                bound = set()
                for name in tracked.intersection(scope.get_identifiers()):
                    try:
                        sym = scope.lookup(name)
                    except KeyError:
                        continue
                    if not sym.is_global() or sym.is_assigned() or sym.is_imported():
                        bound.add(name)
                    if sym.is_declared_global() and (sym.is_assigned() or sym.is_imported()):
                        mutated_globals.add(name)
                reserved.setdefault((scope.get_name(), scope.get_lineno()), set()).update(bound)
            self.volatile_targets.update(f"{mod}:{name}" for name in mutated_globals)
            safe_bindings = {name: target for name, target in bindings.items()
                             if name not in mutated_globals}
            methods={k:n for k,(s,n,c) in self.class_index.methods.items()
                     if s is source and c in self.classes and isinstance(n,ast.FunctionDef)}
            methods.update({k: n for k, n in self.properties.items()
                            if k.rpartition(":")[0] in self.classes
                            and self.class_index.classes[k.rpartition(":")[0]][0] is source})
            for key,node in {**direct,**methods}.items():
                if key not in methods and bindings.get(node.name)!=f"{mod}.{node.name}":
                    continue
                args=node.args
                names={a.arg for a in (*args.posonlyargs,*args.args,*args.kwonlyargs)}
                if args.vararg: names.add(args.vararg.arg)
                if args.kwarg: names.add(args.kwarg.arg)
                unsupported = False
                generator = False
                has_exceptions = False
                for n in function_creation_nodes(node.body):
                    if isinstance(n, (ast.Yield, ast.YieldFrom)):
                        generator = True
                    if isinstance(n, (ast.Try, ast.Raise)):
                        has_exceptions = True
                    if isinstance(n, (ast.Global, ast.Nonlocal)):
                        unsupported = True
                        break
                    if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):
                        names.add(n.id)
                    elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                        names.add(n.name)
                    elif isinstance(n, ast.ExceptHandler) and n.name:
                        names.add(n.name)
                    elif isinstance(n,(ast.Import,ast.ImportFrom)):
                        names.update(a.asname or a.name.split(".")[0] for a in n.names)
                if unsupported:
                    continue
                # symtable also covers implicit bindings (except/match and
                # assignment expressions in comprehensions).
                names.update(reserved.get((node.name, node.lineno), ()))
                builtins=set()
                if not wildcard:
                    for name in OBJECT_BUILTINS if has_exceptions else CONTAINER_BUILTINS:
                        if name in names or name in reserved.get((node.name, node.lineno), ()): continue
                        if name in mutated_globals: continue
                        try:
                            symbol=source.lexical_table.lookup(name)
                        except KeyError:
                            builtins.add(name)
                        except (SyntaxError,ValueError):
                            pass
                        else:
                            if not(symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace()):
                                builtins.add(name)
                self.functions[key]=Function(key,source,node,safe_bindings,names,builtins,generator)

    def mark_explain(self, fn, node):
        if self.explanation is not None:
            self.explanation.mark(fn, node)

    def explain(self, kind, reason, fn=None, node=None, *, line=None):
        if self.explanation is not None:
            self.explanation.emit(kind, reason, fn, node, line=line)

    def limit(self, reason):
        self.explain("limit", reason)
        self.limits.add(reason)
        self.current_limits.add(reason)
        raise Limit

    def tick(self):
        if self.steps>=self.budget:
            self.limit("step-budget")
        self.steps+=1

    def allocate(self, heap, kind, fn, node, *, fields=None, items=None):
        if self.serial>=self.allocations:
            self.mark_explain(fn, node)
            self.limit("allocations")
        self.serial+=1
        heap.objects[self.serial]=Record(kind,(fn.source.path,node.lineno,node.col_offset),
                                        fields or {},items)
        self.explain("heap", "allocation", fn, node)
        return Ref(self.serial)

    def unknown_effect(self, heap, reason="opaque-effect", fn=None, node=None):
        self.explain("uncertainty", reason, fn, node)
        heap.invalidate()
        return UNKNOWN

    def key(self,value,heap):
        value=heap.scalar(value)
        if value.literal is not None and value.literal[0] in {"str","int","bool","NoneType","bytes"}:
            return value.literal[1]
        return _MISSING

    def finite_iterable(self, node, env, heap, fn, depth):
        """Freeze only proven built-in immutable iterables, once per entry."""
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "range" and "range" in fn.builtins
                and 1 <= len(node.args) <= 3 and not node.keywords
                and not any(isinstance(a, ast.Starred) for a in node.args)):
            self.tick()  # the modeled range call still consumes analysis budget
            values = [heap.scalar(self.expr(a, env, heap, fn, depth)) for a in node.args]
            if all(v.literal is not None and v.literal[0] in {"int", "bool"} for v in values):
                try:
                    items = range(*(v.literal[1] for v in values))
                    if len(items) <= MAX_ITEMS:
                        return tuple(constant(i) for i in items)
                    self.limit("loop-iterations")
                except OverflowError:
                    self.limit("loop-iterations")
                except ValueError:
                    return None
            return None
        value = self.expr(node, env, heap, fn, depth)
        if isinstance(value, YieldSequence) and value.creation is node:
            # Only consume a fresh call. Stored iterators may already be exhausted.
            return value.items
        record = heap.objects.get(value.identity) if isinstance(value, Ref) else None
        if record and record.kind == "tuple" and record.precise and record.items is not None:
            return tuple(record.items)
        v = heap.scalar(value)
        if v.literal is not None and v.literal[0] in {"str", "bytes"}:
            if len(v.literal[1]) > MAX_ITEMS:
                self.limit("loop-iterations")
            return tuple(constant(i) for i in v.literal[1])
        return None

    def plain_function_ref(self, name, fn):
        if name in fn.local_names:
            return UNKNOWN
        module, _, simple = fn.bindings.get(name, "").rpartition(".")
        key = f"{module}:{simple}"
        # This syntax only refers to plain direct functions, never bound methods.
        callee = self.functions.get(key)
        if key not in self.volatile_targets and callee is not None and callee.node in callee.source.tree.body:
            return CallableRef(key)
        return UNKNOWN

    def builtin_truth(self, value, heap):
        """Return (known truth or None, effect-free) without testing target objects."""
        if isinstance(value, Ref):
            record = heap.objects.get(value.identity)
            if record and record.precise:
                if record.kind == "dict":
                    return bool(record.fields), True
                if record.kind in {"list", "tuple"} and record.items is not None:
                    return bool(record.items), True
        if isinstance(value, CallableRef):
            return True, True
        scalar = heap.scalar(value)
        # Exact builtins can have an unknown value, but their truth test does
        # not invoke target-defined __bool__ or __len__.
        if not scalar.types or not scalar.types <= BOOL_TEST_BUILTINS:
            return None, False
        return truth(scalar), True

    def expr_bool(self, node, env, heap, fn, depth):
        """Evaluate reached operands once, preserving Python's selected operand."""
        outcomes = []
        last = len(node.values) - 1
        stop_when = isinstance(node.op, ast.Or)
        for index, operand in enumerate(node.values):
            value = self.expr(operand, env, heap, fn, depth)
            if index == last:
                # The final operand is selected, not truth-tested.
                break
            condition, safe = self.builtin_truth(value, heap)
            if not safe:
                return self.unknown_effect(heap, "opaque-truthiness", fn, operand)
            if condition is stop_when:
                self.explain("flow", "boolean-short-circuit", fn, operand)
                break
            if condition is None:
                self.explain("flow", "multiple-possible-branches", fn, operand)
                self.mark_explain(fn, operand)
                self.split()
                # Stop on a sibling snapshot. Only the continuing branch
                # sees later call effects and slot writes.
                outcomes.append((value, heap.clone()))
        if not outcomes:
            return value
        outcomes.append((value, heap))
        return heap.merge(outcomes)

    def expr(self,node,env,heap,fn,depth):
        self.mark_explain(fn, node)
        self.tick()
        if isinstance(node,ast.Constant): return constant(node.value)
        if isinstance(node,ast.Name):
            value = env[node.id] if node.id in env else self.plain_function_ref(node.id, fn)
            if value == UNKNOWN:
                self.explain("uncertainty", "unproven-name-value", fn, node)
            return value
        if isinstance(node,(ast.List,ast.Tuple)):
            if len(node.elts)>MAX_FIELDS or any(isinstance(e,ast.Starred) for e in node.elts):
                return self.unknown_effect(heap, "unsupported-collection-literal", fn, node)
            vals=[self.expr(e,env,heap,fn,depth) for e in node.elts]
            return self.allocate(heap,"list" if isinstance(node,ast.List) else "tuple",fn,node,items=vals)
        if isinstance(node,ast.Dict):
            if len(node.keys)>MAX_FIELDS or any(k is None for k in node.keys):
                return self.unknown_effect(heap, "unsupported-collection-literal", fn, node)
            fields={}
            for k,v in zip(node.keys,node.values):
                key=self.key(self.expr(k,env,heap,fn,depth),heap)
                value=self.expr(v,env,heap,fn,depth)
                if key is _MISSING:
                    return self.unknown_effect(heap, "unproven-dictionary-key", fn, k)
                fields[key]=value
            return self.allocate(heap,"dict",fn,node,fields=fields)
        if isinstance(node,ast.Attribute):
            ref=self.expr(node.value,env,heap,fn,depth)
            return self.read_attribute(ref,node.attr,heap,fn,node,depth)
        if isinstance(node,ast.Subscript):
            ref=self.expr(node.value,env,heap,fn,depth)
            key=self.key(self.expr(node.slice,env,heap,fn,depth),heap)
            return self.read_index(ref,key,heap,fn,node)
        if isinstance(node,ast.BinOp):
            left=heap.scalar(self.expr(node.left,env,heap,fn,depth))
            right=heap.scalar(self.expr(node.right,env,heap,fn,depth))
            result=binary(node.op,left,right)
            if (isinstance(node.op, ast.Mod) and result == known("int")
                    and right.literal is not None and right.literal[0] == "int"
                    and 1 <= right.literal[1] <= MAX_ITEMS):
                return IntChoices(frozenset(range(right.literal[1])))
            if result==UNKNOWN:
                self.unknown_effect(heap, "unsupported-operator", fn, node)
            return result
        if isinstance(node,ast.UnaryOp):
            result=unary(node.op,heap.scalar(self.expr(node.operand,env,heap,fn,depth)))
            if result==UNKNOWN:
                self.unknown_effect(heap, "unsupported-operator", fn, node)
            return result
        if isinstance(node,ast.Compare) and len(node.ops)==1:
            left=self.expr(node.left,env,heap,fn,depth)
            right=self.expr(node.comparators[0],env,heap,fn,depth)
            if isinstance(node.ops[0], (ast.Is, ast.IsNot)):
                if isinstance(node.left, ast.Name) and isinstance(node.comparators[0], ast.Name) and node.left.id == node.comparators[0].id:
                    return constant(isinstance(node.ops[0], ast.Is))
                a, b = identities(left), identities(right)
                if a and b:
                    if a == b and len(a) == 1:
                        self.explain("heap", "must-alias-identity-test", fn, node)
                        return constant(isinstance(node.ops[0], ast.Is))
                    if a.isdisjoint(b) and self.distinct_allocations(a | b, heap):
                        self.explain("heap", "disjoint-identity-test", fn, node)
                        return constant(isinstance(node.ops[0], ast.IsNot))
                    return known("bool")
                if left == UNKNOWN or right == UNKNOWN or a or b:
                    # Identity comparison itself never calls user-defined equality.
                    return known("bool")
                return compare(node.ops[0], identity_scalar(heap.scalar(left)),
                               identity_scalar(heap.scalar(right)))
            if identities(left) or identities(right) or left==UNKNOWN or right==UNKNOWN:
                return self.unknown_effect(heap, "unsupported-comparison", fn, node)
            result = compare(node.ops[0],heap.scalar(left),heap.scalar(right))
            if result == UNKNOWN:
                self.explain("uncertainty", "comparison-not-proven", fn, node)
            return result
        if isinstance(node,ast.BoolOp):
            return self.expr_bool(node,env,heap,fn,depth)
        if isinstance(node,ast.IfExp):
            test=truth(heap.scalar(self.expr(node.test,env,heap,fn,depth)))
            if test is not None:
                return self.expr(node.body if test else node.orelse,env,heap,fn,depth)
            self.explain("flow", "multiple-possible-branches", fn, node.test)
            self.split()
            outcomes=[]
            for arm in (node.body,node.orelse):
                branch=heap.clone()
                outcomes.append((self.expr(arm,dict(env),branch,fn,depth),branch))
            return heap.merge(outcomes)
        if isinstance(node,ast.Call):
            return self.invoke(node,env,heap,fn,depth)
        return self.unknown_effect(heap, "unsupported-expression", fn, node)

    def getter(self, kind, name):
        if self.properties:
            for owner in self.class_index.mro.get(kind, ()):
                if name in self.class_index.blocked[owner]:
                    key = f"{owner}:{name}"
                    return key if key in self.properties else None
        return None

    def read_attribute(self,ref,name,heap,fn=None,node=None,depth=0):
        if isinstance(ref,MayRef):
            self.split()
            outcomes=[]
            for ident in sorted(ref.identities):
                branch=heap.clone()
                outcomes.append((self.read_attribute(Ref(ident),name,branch,fn,node,depth),branch))
            return heap.merge(outcomes)
        record=heap.objects.get(ref.identity) if isinstance(ref,Ref) else None
        if record and record.precise and record.kind in self.classes:
            getter = self.getter(record.kind, name)
            if getter:
                if getter not in self.functions:
                    return self.unknown_effect(heap, "opaque-field-read", fn, node)
                return self.call(getter, [ref], {}, heap, depth + 1, fn, node)
            if name not in record.fields:
                target = self.class_index.method(record.kind, name)
                if target in self.functions:
                    return CallableRef(target, ref)
            value = record.fields.get(name,UNKNOWN)
            if value == UNKNOWN:
                self.explain("uncertainty", "unproven-field-value", fn, node)
            return value
        return self.unknown_effect(heap, "opaque-field-read", fn, node)

    def read_index(self,ref,key,heap,fn=None,node=None):
        if isinstance(ref,MayRef):
            self.split()
            outcomes=[]
            for ident in sorted(ref.identities):
                branch=heap.clone()
                outcomes.append((self.read_index(Ref(ident),key,branch,fn,node),branch))
            return heap.merge(outcomes)
        record=heap.objects.get(ref.identity) if isinstance(ref,Ref) else None
        if record and record.precise:
            if record.kind=="dict" and key is not _MISSING:
                value = record.fields.get(key,UNKNOWN)
                if value == UNKNOWN:
                    self.explain("uncertainty", "unproven-slot-value", fn, node)
                return value
            if record.kind in {"list","tuple"} and record.items is not None and isinstance(key,int):
                if -len(record.items)<=key<len(record.items):
                    value = record.items[key]
                    if value == UNKNOWN:
                        self.explain("uncertainty", "unproven-slot-value", fn, node)
                    return value
        return self.unknown_effect(heap, "opaque-index-read", fn, node)

    def augment_integer_local(self, node, env, heap, fn, depth):
        """Rebind an exact immutable local, never emulate mutable __iop__."""
        if not isinstance(node.target, ast.Name) or type(node.op) not in ARITH:
            return False
        name = node.target.id
        # A local read precedes the RHS in Python. Never substitute a
        # same-named global or evaluate RHS effects for an unbound local.
        if name not in fn.local_names or name not in env:
            return False

        def exact_integer(value):
            return (isinstance(value, Value) and value.literal is not None
                    and value.literal[0] in {"int", "bool"})

        left = env[name]
        if not exact_integer(left):
            return False
        right = self.expr(node.value, env, heap, fn, depth)
        if not exact_integer(right):
            return False
        result = binary(node.op, left, right)
        if result == UNKNOWN:
            return False
        env[name] = result
        self.explain("flow", "modeled-local-integer-update", fn, node)
        return True

    def assign(self,target,value,env,heap,fn,depth):
        if isinstance(target,ast.Name):
            env[target.id]=value
            return True
        if isinstance(target,(ast.Tuple,ast.List)) and isinstance(value,Ref):
            record=heap.objects.get(value.identity)
            if record and record.precise and record.items is not None and len(record.items)==len(target.elts):
                return all(self.assign(t,v,env,heap,fn,depth) for t,v in zip(target.elts,list(record.items)))
        if isinstance(target,ast.Attribute):
            ref=self.expr(target.value,env,heap,fn,depth)
            return self.write_slot(ref,target.attr,value,heap,attribute=True,fn=fn,node=target)
        if isinstance(target,ast.Subscript):
            ref=self.expr(target.value,env,heap,fn,depth)
            key=self.key(self.expr(target.slice,env,heap,fn,depth),heap)
            return self.write_slot(ref,key,value,heap,fn=fn,node=target)
        self.unknown_effect(heap, "unsupported-assignment-target", fn, target)
        return False

    def write_slot(self,ref,key,value,heap,attribute=False,fn=None,node=None,weak=False):
        if isinstance(ref,MayRef):
            self.split()
            outcomes=[]
            statuses=[]
            for ident in sorted(ref.identities):
                branch=heap.clone()
                statuses.append(self.write_slot(Ref(ident),key,value,branch,attribute,fn,node,weak=True))
                outcomes.append((constant(None),branch))
            heap.merge(outcomes)
            return all(statuses)
        record=heap.objects.get(ref.identity) if isinstance(ref,Ref) else None
        if record and record.precise:
            if attribute and self.getter(record.kind, key):
                self.unknown_effect(heap, "opaque-slot-write", fn, node)
                return False
            if (attribute and record.kind in self.classes or not attribute and record.kind=="dict") and key is not _MISSING and (key in record.fields or len(record.fields)<MAX_FIELDS):
                record.fields[key]=value
                self.explain("heap", "weak-slot-write" if weak else "precise-slot-write", fn, node)
                return True
            if not attribute and record.kind=="list" and record.items is not None and isinstance(key,int) and -len(record.items)<=key<len(record.items):
                record.items[key]=value
                self.explain("heap", "weak-slot-write" if weak else "precise-slot-write", fn, node)
                return True
        self.unknown_effect(heap, "opaque-slot-write", fn, node)
        return False

    def local_function(self, node):
        """Only straight-line reads and slot updates, without local rebinding."""
        args = node.args
        if (args.vararg or args.kwarg or args.kwonlyargs or args.defaults
                or len(node.body) > MAX_FIELDS):
            return UNKNOWN
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], (ast.Attribute, ast.Subscript)):
                    return UNKNOWN
            elif not isinstance(stmt, ast.Return):
                return UNKNOWN
            for part in ast.walk(stmt):
                self.tick()
                if not isinstance(part, (ast.Assign, ast.Return, ast.Name, ast.Load, ast.Store,
                                         ast.Constant, ast.Attribute, ast.Subscript, ast.List, ast.Tuple,
                                         ast.Dict, ast.BinOp, ast.operator, ast.UnaryOp, ast.unaryop)):
                    return UNKNOWN
        return LocalFunction(node, self.frames[-1].token)

    def invoke_local(self, alias, args, kwargs, env, heap, fn, depth, node):
        # Read cells from the current CFG path. An escaped function must never
        # capture a different invocation's locals, even at the same stack depth.
        definition = alias.node
        params = (*definition.args.posonlyargs, *definition.args.args)
        if alias.owner is not self.frames[-1].token or kwargs or len(params) != len(args):
            return self.unknown_effect(heap, "unresolved-call", fn, node)
        if depth + 1 >= self.depth:
            self.limit("call-depth")
        local = env.copy()
        local.update((param.arg, arg) for param, arg in zip(params, args))
        for stmt in definition.body:
            self.tick()
            value = (self.expr(stmt.value, local, heap, fn, depth + 1)
                     if stmt.value is not None else constant(None))
            if isinstance(stmt, ast.Return):
                return value
            if not self.assign(stmt.targets[0], value, local, heap, fn, depth + 1):
                return UNKNOWN
        return constant(None)

    def invoke(self,node,env,heap,fn,depth):
        if any(isinstance(a,ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            return self.unknown_effect(heap, "unsupported-call-arguments", fn, node)
        receiver=None
        imported = None
        if isinstance(node.func,ast.Attribute):
            imported = literal_import(node.func.value, fn, self.importable)
            root=node.func
            while isinstance(root,ast.Attribute): root=root.value
            if imported:
                # Import hooks and top-level statements can invalidate the heap.
                self.unknown_effect(heap, "opaque-effect", fn, node.func.value)
            elif not (isinstance(root,ast.Name) and root.id not in fn.local_names and qualified(node.func,fn.bindings)):
                receiver=self.expr(node.func.value,env,heap,fn,depth)
        args=[self.expr(a,env,heap,fn,depth) for a in node.args]
        kwargs={k.arg:self.expr(k.value,env,heap,fn,depth) for k in node.keywords}
        if len(kwargs)!=len(node.keywords): return self.unknown_effect(heap, "unresolved-call", fn, node)
        if imported:
            key = f"{imported}:{node.func.attr}"
            if key in self.functions and key not in self.volatile_targets:
                return self.call(key, args, kwargs, heap, depth + 1, fn, node)
            return self.unknown_effect(heap, "unresolved-call", fn, node)
        if identities(receiver):
            return self.invoke_method(receiver,node,args,kwargs,heap,fn,depth)
        if isinstance(node.func, ast.Name):
            alias = env.get(node.func.id)
            if node.func.id == "int" and "int" in fn.builtins and not kwargs and len(args) == 1:
                scalar = heap.scalar(args[0])
                if scalar.literal is not None and scalar.literal[0] in {"int", "bool"}:
                    return constant(int(scalar.literal[1]))
                if not scalar.types or not scalar.types <= {"int", "bool", "float", "str", "bytes"}:
                    # Conversion hooks may mutate any reachable object.
                    self.unknown_effect(heap, "opaque-effect", fn, node)
                return known("int")
            if isinstance(alias, LocalFunction):
                return self.invoke_local(alias, args, kwargs, env, heap, fn, depth, node)
            if isinstance(alias, CallableRef):
                if alias.receiver is not None:
                    args = [alias.receiver, *args]
                return self.call(alias.key, args, kwargs, heap, depth+1, fn, node)
        # A builtin tuple made from a generator has a known outer kind, but
        # consuming it can call arbitrary code: do not infer elements or retain
        # pre-call heap contents. Unsupported signatures remain unknown.
        if (isinstance(node.func, ast.Name) and node.func.id == "tuple" and
                "tuple" in fn.builtins and not kwargs and len(args) == 1 and
                isinstance(node.args[0], ast.GeneratorExp)):
            self.unknown_effect(heap, "opaque-iterator-consumption", fn, node)
            return known("tuple")
        if isinstance(node.func,ast.Name) and node.func.id=="len" and "len" in fn.builtins and len(args)==1 and not kwargs:
            value=args[0]
            record=heap.objects.get(value.identity) if isinstance(value,Ref) else None
            if record and record.precise:
                if record.items is not None: return constant(len(record.items))
                if record.kind=="dict": return constant(len(record.fields))
            if isinstance(value,Value) and value.literal is not None and value.literal[0] in {"str","bytes"}:
                return constant(len(value.literal[1]))
            self.unknown_effect(heap, "opaque-length-input", fn, node)
            return known("int")
        target=node.func
        while isinstance(target,ast.Attribute): target=target.value
        if isinstance(target,ast.Name) and target.id not in fn.local_names:
            dotted=qualified(node.func,fn.bindings)
            mod,_,name=dotted.rpartition(".")
            key=f"{mod}:{name}"
            if key in self.volatile_targets:
                return self.unknown_effect(heap, "volatile-call-target", fn, node)
            if dotted in self.classes:
                init=self.class_index.method(dotted,"__init__")
                if init is None and (args or kwargs): return self.unknown_effect(heap, "unresolved-call", fn, node)
                result=self.allocate(heap,dotted,fn,node)
                if init is not None:
                    if init not in self.functions: return self.unknown_effect(heap, "unresolved-call", fn, node)
                    returned=self.call(init,[result,*args],kwargs,heap,depth+1,fn,node)
                    if heap.scalar(returned)!=constant(None): return self.unknown_effect(heap, "unresolved-call", fn, node)
                return result
            if key in self.functions:
                return self.call(key,args,kwargs,heap,depth+1,fn,node)
        return self.unknown_effect(heap, "unresolved-call", fn, node)

    def invoke_method(self,receiver,node,args,kwargs,heap,fn,depth):
        if isinstance(receiver,MayRef):
            self.split()
            outcomes=[]
            for ident in sorted(receiver.identities):
                branch=heap.clone()
                outcomes.append((self.invoke_method(Ref(ident),node,args,kwargs,branch,fn,depth),branch))
            return heap.merge(outcomes)
        record=heap.objects.get(receiver.identity)
        if record and record.precise:
            method=node.func.attr
            if record.kind=="list" and record.items is not None and not kwargs:
                if method == "insert" and len(args) == 2 and len(record.items) < MAX_FIELDS:
                    index = self.key(args[0], heap)
                    if isinstance(index, int) and -(1 << 31) <= index < 1 << 31:
                        record.items.insert(index, args[1])
                        return constant(None)
                if method == "extend" and len(args) == 1 and isinstance(args[0], Ref):
                    other = heap.objects.get(args[0].identity)
                    if (other and other.precise and other.kind in {"list", "tuple"}
                            and other.items is not None and len(record.items) + len(other.items) <= MAX_FIELDS):
                        record.items.extend(other.items)
                        return constant(None)
                if method == "pop" and len(args) == 1:
                    index = self.key(args[0], heap)
                    if isinstance(index, int) and -len(record.items) <= index < len(record.items):
                        return record.items.pop(index)
                if method=="append" and len(args)==1 and len(record.items)<MAX_FIELDS:
                    self.explain("heap", "modeled-list-append", fn, node)
                    record.items.append(args[0]); return constant(None)
                if method=="pop" and not args and record.items:
                    self.explain("heap", "modeled-list-pop", fn, node)
                    return record.items.pop()
                if method=="clear" and not args:
                    self.explain("heap", "modeled-container-clear", fn, node)
                    record.items.clear(); return constant(None)
            if record.kind=="dict" and not kwargs:
                if method=="get" and len(args) in (1,2):
                    key=self.key(args[0],heap)
                    if key is not _MISSING:
                        return record.fields.get(key,args[1] if len(args)==2 else constant(None))
                if method=="clear" and not args:
                    self.explain("heap", "modeled-container-clear", fn, node)
                    record.fields.clear(); return constant(None)
            if record.kind in self.classes and method not in record.fields:
                target=self.class_index.method(record.kind,method)
                if target in self.functions:
                    return self.call(target,[receiver,*args],kwargs,heap,depth+1,fn,node)
        return self.unknown_effect(heap, "unresolved-method", fn, node)

    def tail_plan(self, fn):
        if fn.key not in self.tail_plans:
            self.tail_plans[fn.key] = direct_tail_plan(self, fn)
        return self.tail_plans[fn.key]

    def rooted_tail_refs(self, frame):
        roots = set()
        for value in frame.env.values():
            self.tick()
            if isinstance(value, Ref):
                roots.add(value.identity)
        return roots

    def proven_tail_site(self, fn, node):
        if fn is None or node is None:
            return False
        plan = self.tail_plan(fn)
        if id(node) not in plan.calls:
            return False
        ref_store = any(store.argument is not None for store in plan.stores)
        if not ref_store and not plan.reads:
            return True
        # A forwarding caller need not belong to the cut cycle. Check its
        # reference lifetimes and read addresses before dropping its path.
        if not self.frames or self.frames[-1].fn is not fn:
            return False
        roots = self.rooted_tail_refs(self.frames[-1]) if ref_store else None
        return self.tail_footprint(len(self.frames) - 1, node, roots) is not None

    @staticmethod
    def tail_slot(frame, access, *, read=False):
        receiver = frame.env[access.receiver]
        if not isinstance(receiver, Ref):
            return None
        record = frame.entry_heap.objects.get(receiver.identity)
        if record is None or not record.precise:
            return None
        key = access.key
        if record.kind == "dict" and key in record.fields:
            return receiver.identity, record.kind, key
        if ((record.kind == "list" or read and record.kind == "tuple") and record.items is not None
                and type(key) in (int, bool) and -len(record.items) <= key < len(record.items)):
            return receiver.identity, record.kind, int(key) % len(record.items)
        return None

    @staticmethod
    def projected_tail_ref(heap, value, roots):
        if not isinstance(value, Ref) or value.identity not in roots:
            return None
        record = heap.objects.get(value.identity)
        if record is None or not record.precise:
            return None
        return ("ref", value.identity)

    def projected_tail_value(self, heap, location, roots=None):
        ident, kind, key = location
        record = heap.objects.get(ident)
        if record is None or not record.precise or record.kind != kind:
            return None
        if kind == "dict":
            value = record.fields.get(key)
        elif record.items is not None and key < len(record.items):
            value = record.items[key]
        else:
            return None
        # Equal scalar state is not Python identity. Exact, separately rooted
        # references use their allocation ID and never mix with scalar labels.
        if isinstance(value, Value) and value.literal is not None and value.literal[0] in SLOT_LITERAL_TYPES:
            return value.literal
        return self.projected_tail_ref(heap, value, roots) if roots is not None else None

    def tail_footprint(self, start, node, roots=None):
        slots = {}
        reads = set()
        ref_store = False
        for index in range(start, len(self.frames)):
            self.tick()
            frame = self.frames[index]
            site = self.frames[index + 1].site if index + 1 < len(self.frames) else node
            plan = self.tail_plan(frame.fn)
            if id(site) not in plan.calls:
                return None
            # This read proof applies only to a completely read-only
            # corridor, not to an order-sensitive combination with stores.
            if (plan.reads and (slots or plan.stores)) or (plan.stores and reads):
                return None
            for access in plan.reads:
                self.tick()
                location = self.tail_slot(frame, access, read=True)
                if location is None:
                    return None
                reads.add(location)
                if len(reads) > MAX_RECURSIVE_HEAP_SLOTS:
                    self.limit("recursive-heap-slots")
            for store in plan.stores:
                self.tick()
                location = self.tail_slot(frame, store)
                if location is None:
                    return None
                if roots is not None:
                    if self.projected_tail_value(frame.entry_heap, location, roots) is None:
                        return None
                    if (store.argument is not None and self.projected_tail_ref(
                            frame.entry_heap, frame.env[store.argument], roots) is None):
                        return None
                ref_store |= store.argument is not None
                slots[location] = None
                if len(slots) > MAX_RECURSIVE_HEAP_SLOTS:
                    self.limit("recursive-heap-slots")
        return slots, ref_store

    def tail_cycle(self, key, env, heap, node):
        # Compare the entire explicit slot footprint; literal-only corridors
        # retain their existing narrower guard.
        active = self.active_frames.get(key, ())
        for start in reversed(active):
            self.tick()
            first = self.frames[start]
            if first.env != env:
                continue
            footprint = self.tail_footprint(start, node)
            if footprint is None:
                self.explain("uncertainty", "unproven-tail-footprint", self.frames[-1].fn, node)
                return False
            slots, ref_store = footprint
            roots = None
            if ref_store:
                oldest = active[0]
                roots = self.rooted_tail_refs(self.frames[oldest])
                # The oldest activation stays on the modeled Python stack and
                # its parameters are never rebound. Check its transient prefix
                # too: overwriting unknown/unrooted old contents may have
                # released an object, even if a later entry appears to repeat.
                if self.tail_footprint(oldest, node, roots) is None:
                    self.explain("uncertainty", "unproven-tail-reference-lifetime", self.frames[-1].fn, node)
                    return False
            for location in slots:
                self.tick()
                before = self.projected_tail_value(first.entry_heap, location, roots)
                if before is None or before != self.projected_tail_value(heap, location, roots):
                    self.explain("flow", "tail-slot-state-not-matched", self.frames[-1].fn, node)
                    break
            else:
                return True
            # A different intermediate snapshot does not rule out a finite
            # cycle back to an earlier state of the same arguments.
        return False

    def call(self,key,args,kwargs,heap,depth,caller=None,node=None):
        if caller is not None:
            self.mark_explain(caller, node)
        if depth>=self.depth: self.limit("call-depth")
        fn=self.functions[key]
        a=fn.node.args
        positional=(*a.posonlyargs,*a.args)
        names=[n.arg for n in positional]
        allowed=names+[n.arg for n in a.kwonlyargs]
        if a.vararg or a.kwarg or len(args)>len(names):
            return self.unknown_effect(heap, "unmodeled-call-binding", caller or fn, node or fn.node)
        env=dict(zip(names,args))
        for name,value in kwargs.items():
            if name in env or name not in allowed or name in {n.arg for n in a.posonlyargs}:
                return self.unknown_effect(heap, "unmodeled-call-binding", caller or fn, node or fn.node)
            env[name]=value
        defaults=dict(zip(names[len(names)-len(a.defaults):],a.defaults))
        defaults.update((n.arg,d) for n,d in zip(a.kwonlyargs,a.kw_defaults) if d is not None)
        for name in allowed:
            if name not in env:
                if name not in defaults or not isinstance(defaults[name],ast.Constant):
                    return self.unknown_effect(heap, "unmodeled-call-binding", caller or fn, node or fn.node)
                env[name]=constant(defaults[name].value)
        if caller is not None:
            self.calls.add((caller.key,key,node.lineno))
            self.explain("flow", "resolved-project-call", caller, node)
        if fn.generator:
            self.tick()
            # Calling a plain generator creates the iterator. Its body runs
            # only on consumption, never at this point.
            self.explain("return", "generator-body-not-entered", fn, fn.node)
            if isinstance(node, ast.Call) and len(fn.node.body) <= MAX_ITEMS:
                items = []
                for stmt in fn.node.body:
                    self.tick()
                    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Yield):
                        break
                    value = stmt.value.value
                    if isinstance(value, ast.Name) and value.id in env:
                        items.append(env[value.id])
                    elif value is None or isinstance(value, ast.Constant):
                        items.append(constant(None if value is None else value.value))
                    else:
                        break
                else:
                    return YieldSequence(tuple(items), node)
            return known("generator")
        if self.tail_cycle(key, env, heap, node):
            self.explain("flow", "repeated-tail-context-cut", caller, node)
            return BOTTOM
        self.active_frames.setdefault(key, []).append(len(self.frames))
        self.frames.append(TailFrame(fn, env.copy(), node, heap))
        try:
            program = self.programs.get(key)
            if program is None:
                try:
                    program = Program.from_function(fn)
                except (ValueError, RecursionError):
                    self.limit("cfg-budget")
                self.programs[key] = program
                if len(self.programs) > MAX_CACHED_CFGS:
                    self.programs.popitem(last=False)
            else:
                self.programs.move_to_end(key)
            outcomes = run_cfg(self, program, env, heap.clone(), fn, depth)
        except RecursionError:
            self.limit("python-recursion")
        finally:
            self.frames.pop()
            active = self.active_frames[key]
            active.pop()
            if not active:
                del self.active_frames[key]
        normal = [(result, state) for result, state in outcomes if result != BOTTOM]
        if outcomes and not normal:
            if self.proven_tail_site(caller, node):
                return BOTTOM
            # Outside a checked tail corridor, a cut alone is not evidence of
            # a type or of termination. Do not expose the internal bottom.
            self.limit("recursive-context")
        if not outcomes:
            self.explain("uncertainty", "no-modeled-normal-exit", fn, fn.node)
        return heap.merge(normal)

    def split(self):
        if self.splits>=self.branches: self.limit("branch-budget")
        self.splits+=1

    def distinct_allocations(self, ids, heap):
        # Distinct tuples can be interned. UNKNOWN/opaque objects do not qualify.
        return all(i in heap.objects and
                   (heap.objects[i].kind in {"list", "dict"} or heap.objects[i].kind in self.classes)
                   for i in ids)

    def edge_env(self, test, taken, env, heap):
        if (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Eq, ast.NotEq))
                and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Constant)
                and type(test.comparators[0].value) is int):
            name, literal = test.left.id, test.comparators[0].value
            value = env.get(name)
            if isinstance(value, IntChoices):
                equal = taken == isinstance(test.ops[0], ast.Eq)
                remaining = value.values & {literal} if equal else value.values - {literal}
                if not remaining:
                    return None
                narrowed = constant(next(iter(remaining))) if len(remaining) == 1 else IntChoices(remaining)
                return {**env, name: narrowed}
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Is, ast.IsNot))
                and isinstance(test.left, ast.Name) and isinstance(test.comparators[0], ast.Name)):
            return env
        left, right = test.left.id, test.comparators[0].id
        a, b = identities(env.get(left)), identities(env.get(right))
        if not a or not b or not self.distinct_allocations(a | b, heap):
            return env
        equal = taken == isinstance(test.ops[0], ast.Is)
        if equal:
            a = b = a & b
        elif len(a) == 1:
            b = b - a
        elif len(b) == 1:
            a = a - b
        if not a or not b:
            return None
        result = env.copy()
        for name, ids in ((left, a), (right, b)):
            result[name] = Ref(next(iter(ids))) if len(ids) == 1 else MayRef(ids)
        return result

    def observe(self, key, start, end, kind):
        if self.flow_edges is not None:
            self.flow_edges.add((key, start.id, start.line, end.id, end.line, kind))

    def report(self):
        rows=[]
        for key,fn in sorted(self.functions.items()):
            if self.explanation is not None:
                self.explanation.begin(fn)
            # Treat externally supplied parameters as unknown, never fabricate instances.
            heap=Heap()
            self.splits=0
            self.current_limits=set()
            try:
                args=[UNKNOWN]*len((*fn.node.args.posonlyargs,*fn.node.args.args))
                kwargs={a.arg:UNKNOWN for a in fn.node.args.kwonlyargs}
                result=self.call(key,args,kwargs,heap,0)
            except Limit:
                result=UNKNOWN
            value=heap.scalar(result)
            record=heap.objects.get(result.identity) if isinstance(result,Ref) else None
            if not value.types and not self.current_limits:
                self.explain("uncertainty", "return-summary-unknown", fn, fn.node)
            row={"function":key,"path":fn.source.path,"line":fn.node.lineno,
                 "return_types":sorted(value.types) if value.types else None,
                 "return_sites":[],"returned_fields":{},
                 "limit_reasons":sorted(self.current_limits)}
            sites={heap.objects[i].site for i in identities(result) if i in heap.objects}
            row["return_sites"]=[{"path":p,"line":l,"column":c} for p,l,c in sorted(sites)]
            if record is not None:
                if record.precise and record.kind in self.classes:
                    row["returned_fields"]={k:sorted(heap.scalar(v).types) if heap.scalar(v).types else None
                                            for k,v in sorted(record.fields.items())}
            rows.append(row)
        report = {"functions":rows,"steps":self.steps,"allocations":self.serial,
                "limited":bool(self.limits),"limit_reasons":sorted(self.limits),
                "observed_calls":[{"caller":a,"callee":b,"line":l} for a,b,l in sorted(self.calls)],
                "experimental":True}
        if self.flow_edges is not None:
            report["flow_evidence"] = [{"function": key, "from": a, "from_line": la,
                                        "to": b, "to_line": lb, "kind": kind}
                                       for key, a, la, b, lb, kind in sorted(self.flow_edges)]
        if self.explanation is not None:
            report["heap_explanation"] = self.explanation.to_dict()
        return report


_MISSING=object()
