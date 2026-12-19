"""Shared lexical import and callable-name resolution."""
import ast
from collections import Counter
from pathlib import PurePosixPath

def module_name(path: str) -> str:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if parts and parts[0] == "src":
        parts.pop(0)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts and all(p.isidentifier() for p in parts) else ""


def lexical_nodes(body):
    """Walk current lexical body, not nested function/class bodies."""
    pending = list(reversed(body))
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Annotations, defaults, decorators and class bases can execute now.
            fields = [child for key, value in ast.iter_fields(node) if key != "body"
                      for child in (value if isinstance(value, list) else [value])
                      if isinstance(child, ast.AST)]
            pending.extend(reversed(fields))
        elif not isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def import_base(name, source, node):
    if not node.level:
        return node.module or ""
    package = name.split(".") if PurePosixPath(source.path).name == "__init__.py" else name.split(".")[:-1]
    if node.level > len(package):
        return ""
    return ".".join(package[:len(package) - node.level + 1] + ([node.module] if node.module else []))


def global_bindings(name, source, functions, *, lexical=None):
    """Resolve unambiguous direct definitions and imports only."""
    candidates = {}
    counts = Counter()
    direct = {id(node) for node in source.tree.body}
    wildcard = False
    for node in lexical_nodes(source.tree.body) if lexical is None else lexical:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] += 1
            if id(node) in direct and f"{name}:{node.name}" in functions:
                candidates[node.name] = f"{name}.{node.name}"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            counts[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
        elif isinstance(node, ast.Import):
            for item in node.names:
                key = item.asname or item.name.split(".")[0]
                counts[key] += 1
                if id(node) in direct:
                    candidates[key] = item.name if item.asname else key
        elif isinstance(node, ast.ImportFrom):
            base = import_base(name, source, node)
            for item in node.names:
                if item.name == "*":
                    wildcard = True
                    continue
                key = item.asname or item.name
                counts[key] += 1
                if base and id(node) in direct:
                    candidates[key] = f"{base}.{item.name}"
    return {} if wildcard else {k: v for k, v in candidates.items() if counts[k] == 1}


def transparent_functions(source, module, *, include_async=False):
    """Direct definitions, including proven local identity decorators."""
    functions, identities = {}, set()
    if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.decorator_list for n in source.tree.body):
        # A global assignment can replace a decorator between definitions.
        if any(isinstance(n, ast.Global) for n in source.nodes):
            eligible = {}
        else:
            eligible = global_bindings(module, source, {
                f"{module}:{n.name}": None for n in source.tree.body if isinstance(n, ast.FunctionDef)
            })
    else:
        eligible = {}
    for node in source.tree.body:
        if not (isinstance(node, ast.FunctionDef) or include_async and isinstance(node, ast.AsyncFunctionDef)):
            continue
        if not all(isinstance(d, ast.Name) and d.id in identities for d in node.decorator_list):
            continue
        functions[f"{module}:{node.name}"] = node
        if isinstance(node, ast.FunctionDef) and eligible.get(node.name) == f"{module}.{node.name}":
            args = node.args
            positional = [*args.posonlyargs, *args.args]
            if (len(positional) == 1 and not (args.kwonlyargs or args.vararg or args.kwarg)
                    and len(node.body) == 1 and isinstance(node.body[0], ast.Return)
                    and isinstance(node.body[0].value, ast.Name)
                    and node.body[0].value.id == positional[0].arg):
                identities.add(node.name)
    return functions


def importable_modules(counts, sources):
    if any(name.split(".")[0] == "importlib" for name in counts):
        return set()
    if any(isinstance(n, ast.Attribute) and n.attr == "import_module"
           and isinstance(n.ctx, (ast.Store, ast.Del))
           for source in sources if not source.text or "import_module" in source.text for n in source.nodes):
        return set()
    return {name for name, count in counts.items() if name and count == 1}


def literal_import(call, fn, modules):
    """Resolve an absolute literal importlib call without loading the target."""
    if (not isinstance(call, ast.Call) or call.keywords or len(call.args) != 1
            or not isinstance(call.args[0], ast.Constant) or type(call.args[0].value) is not str):
        return None
    target = call.args[0].value
    if target not in modules:
        return None
    root = call.func
    suffix = ""
    if isinstance(root, ast.Attribute):
        suffix = "." + root.attr
        root = root.value
    if (isinstance(root, ast.Name) and root.id not in fn.local_names
            and fn.bindings.get(root.id, "") + suffix == "importlib.import_module"):
        return target
    return None


def resolve(node, bindings, scope, known):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in bindings:
        return None
    if scope is not None:
        try:
            symbol = scope.lookup(node.id)
        except KeyError:
            return None
        if not symbol.is_global() or symbol.is_assigned():
            return None
    dotted = ".".join([bindings[node.id], *reversed(parts)])
    module, _, function = dotted.rpartition(".")
    target = f"{module}:{function}"
    return target if target in known else None


def dotted(node, bindings, scope, module_table):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    if scope is not None:
        try:
            symbol = scope.lookup(node.id)
        except KeyError:
            return ""
        if not symbol.is_global() or symbol.is_assigned():
            return ""
    if node.id in bindings:
        return ".".join([bindings[node.id], *reversed(parts)])
    try:
        symbol = module_table.lookup(node.id)
        if symbol.is_assigned() or symbol.is_imported() or symbol.is_namespace():
            return ""
    except KeyError:
        pass
    return ".".join([node.id, *reversed(parts)])




def scope_tables(table):
    """Symbol tables keyed by unique source declaration name and line."""
    result = {}
    pending = list(table.get_children())
    while pending:
        child = pending.pop()
        result[child.get_name(), child.get_lineno()] = child
        pending.extend(child.get_children())
    return result
