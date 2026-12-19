"""Finite allocation-site identities and conservative static C3 method resolution."""
import ast
from collections import Counter
from dataclasses import dataclass

from .resolution import global_bindings, module_name


def qualified(node, bindings):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in bindings:
        return ".".join([bindings[node.id], *reversed(parts)])
    return ""


@dataclass
class ClassIndex:
    classes: dict
    bases: dict
    methods: dict
    blocked: dict
    mro: dict

    def method(self, cls, name):
        for owner in self.mro.get(cls, ()):
            key = f"{owner}:{name}"
            if key in self.methods:
                return key
            if name in self.blocked[owner]:
                return None
        return None


def c3_merge(sequences):
    sequences = [list(s) for s in sequences if s]
    result = []
    while sequences:
        head = next((s[0] for s in sequences if not any(s[0] in other[1:] for other in sequences)), None)
        if head is None:
            raise ValueError("inconsistent MRO")
        result.append(head)
        sequences = [s[1:] if s[0] == head else s for s in sequences]
        sequences = [s for s in sequences if s]
    return tuple(result)


def index_classes(sources):
    counts = Counter(module_name(s.path) for s in sources)
    classes, bases, methods, blocked = {}, {}, {}, {}
    candidates = {}
    for source in sources:
        name = module_name(source.path)
        if not name or counts[name] != 1:
            continue
        def visit(body, prefix):
            identifiers = Counter(getattr(n, "name", None) for n in body)
            for node in body:
                if isinstance(node, ast.ClassDef) and identifiers[node.name] == 1:
                    if not node.keywords and not node.decorator_list:
                        candidates[f"{prefix}.{node.name}"] = (source, node)
                    visit(node.body, f"{prefix}.{node.name}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and identifiers[node.name] == 1:
                    visit(node.body, f"{prefix}.{node.name}")
        visit(source.tree.body, name)
    class_keys = {c.rsplit(".", 1)[0] + ":" + c.rsplit(".", 1)[1]: None for c in candidates}
    binding_cache = {}
    for key, (source, node) in candidates.items():
        name = module_name(source.path)
        if source.path not in binding_cache:
            binding_cache[source.path] = global_bindings(name, source, class_keys)
        bindings = binding_cache[source.path]
        if key == f"{name}.{node.name}" and bindings.get(node.name) != key:
            continue
        if key != f"{name}.{node.name}" and node.bases:
            continue  # nested base resolution is not yet modeled
        parents = tuple(qualified(base, bindings) for base in node.bases)
        if any(parent not in candidates for parent in parents) or len(set(parents)) != len(parents):
            continue
        classes[key] = (source, node)
        bases[key] = parents
    mro = {}
    def linearize(key, visiting):
        if key in mro:
            return mro[key]
        if key in visiting or key not in classes:
            raise ValueError("unresolved or cyclic base")
        parents = bases[key]
        ancestors = [linearize(parent, visiting | {key}) for parent in parents]
        mro[key] = (key, *c3_merge([*ancestors, parents]))
        return mro[key]
    for key in list(classes):
        try:
            linearize(key, set())
        except (ValueError, RecursionError):
            classes.pop(key, None)
    for key in list(classes):
        if any(parent not in classes for parent in mro.get(key, ())):
            classes.pop(key, None)
    mro = {k: v for k, v in mro.items() if k in classes}
    for key, (source, node) in classes.items():
        names = Counter(getattr(n, "name", None) for n in node.body)
        blocked[key] = {n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        for item in node.body:
            if isinstance(item, (ast.Assign, ast.AnnAssign)):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                blocked[key].update(t.id for t in targets if isinstance(t, ast.Name))
        for item in node.body:
            if (isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.decorator_list
                    and names[item.name] == 1 and (item.args.posonlyargs or item.args.args)
                    and not any(isinstance(n, (ast.Assign, ast.AnnAssign)) and any(
                        isinstance(t, ast.Name) and t.id == item.name
                        for t in (n.targets if isinstance(n, ast.Assign) else [n.target])) for n in node.body)):
                methods[f"{key}:{item.name}"] = (source, item, key)
    return ClassIndex(classes, bases, methods, blocked, mro)


def site(path, node, kind):
    return f"{kind}|{path}:{node.lineno}:{node.col_offset}"


def site_type(ref):
    return ref.split("|", 1)[0]


def slot(node):
    if isinstance(node, ast.Attribute):
        return "." + node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and type(key.value) in (str, int):
            return "[" + repr(key.value) + "]"
        return "[*]"
    return None


def annotation_classes(node, bindings, classes):
    """Recognize project-class union/Optional/Annotated hints without evaluation."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except (SyntaxError, RecursionError):
            return set()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return annotation_classes(node.left, bindings, classes) | annotation_classes(node.right, bindings, classes)
    if isinstance(node, ast.Subscript):
        base = qualified(node.value, bindings)
        members = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        if base in {"typing.Union", "typing.Optional", "typing.Annotated", "typing_extensions.Annotated"}:
            if base.endswith(".Annotated"):
                members = members[:1]
            return set().union(*(annotation_classes(x, bindings, classes) for x in members))
        # Parameterized project class: retain the origin, not generic arguments.
        return {c for c, mro in classes.mro.items() if base in mro}
    cls = qualified(node, bindings)
    return {c for c, mro in classes.mro.items() if cls in mro}
