"""Finite allocation-site identities and conservative single-inheritance lookup."""
import ast
from collections import Counter
from dataclasses import dataclass

from .callgraph import global_bindings, module_name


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

    def method(self, cls, name):
        seen = set()
        while cls in self.classes and cls not in seen:
            seen.add(cls)
            key = f"{cls}:{name}"
            if key in self.methods:
                return key
            if name in self.blocked[cls]:
                return None
            cls = self.bases.get(cls)
        return None


def index_classes(sources):
    counts = Counter(module_name(s.path) for s in sources)
    classes, bases, methods, blocked = {}, {}, {}, {}
    candidates = {}
    for source in sources:
        name = module_name(source.path)
        if not name or counts[name] != 1:
            continue
        identifiers = Counter(getattr(n, "name", None) for n in source.tree.body)
        for node in source.tree.body:
            if (isinstance(node, ast.ClassDef) and identifiers[node.name] == 1
                    and not node.keywords and not node.decorator_list and len(node.bases) <= 1):
                candidates[f"{name}.{node.name}"] = (source, node)
    class_keys = {c.rsplit(".", 1)[0] + ":" + c.rsplit(".", 1)[1]: None for c in candidates}
    binding_cache = {}
    for key, (source, node) in candidates.items():
        name = module_name(source.path)
        if source.path not in binding_cache:
            binding_cache[source.path] = global_bindings(name, source, class_keys)
        bindings = binding_cache[source.path]
        if bindings.get(node.name) != key:
            continue
        parent = qualified(node.bases[0], bindings) if node.bases else None
        if node.bases and parent not in candidates:
            continue
        classes[key] = (source, node)
        bases[key] = parent
    # Remove classes whose base could not be resolved and inheritance cycles.
    for key in list(classes):
        chain, current = set(), key
        while current in classes and current not in chain:
            chain.add(current)
            current = bases[current]
        if current is not None:
            classes.pop(key, None)
    for key, (source, node) in classes.items():
        names = Counter(getattr(n, "name", None) for n in node.body)
        blocked[key] = {n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        for item in node.body:
            if isinstance(item, (ast.Assign, ast.AnnAssign)):
                targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                blocked[key].update(t.id for t in targets if isinstance(t, ast.Name))
        for item in node.body:
            if (isinstance(item, ast.FunctionDef) and not item.decorator_list
                    and names[item.name] == 1 and (item.args.posonlyargs or item.args.args)
                    and not any(isinstance(n, (ast.Assign, ast.AnnAssign)) and any(
                        isinstance(t, ast.Name) and t.id == item.name
                        for t in (n.targets if isinstance(n, ast.Assign) else [n.target])) for n in node.body)):
                methods[f"{key}:{item.name}"] = (source, item, key)
    return ClassIndex(classes, bases, methods, blocked)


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
