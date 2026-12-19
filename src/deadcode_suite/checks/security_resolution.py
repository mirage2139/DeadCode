"""Conservative lexical API resolution for syntactic security checks.

Only unique direct imports and a small set of constructor assignments are
resolved. Rebinding and ambiguous local names remain unknown. No code runs.
"""
import ast
from collections import Counter
from ..resolution import lexical_nodes

_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCOPE = (*_FUNCTION, ast.ClassDef)
_COMP = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_CONSTRUCTORS = frozenset({
    'flask.Flask', 'flask.app.Flask', 'paramiko.SSHClient', 'paramiko.client.SSHClient',
    'requests.Session', 'requests.sessions.Session', 'aiohttp.ClientSession',
    'tarfile.TarFile', 'tarfile.open', 'ssl.SSLContext',
})


def make_resolver(source):
    scopes = {}
    bindings = {}
    parents = {}

    def collect(scope, body, parent):
        parents[scope] = parent
        counts = Counter()
        imports = {}
        assigns = []
        direct = set(body)
        wildcard = False
        if isinstance(scope, _FUNCTION):
            args = scope.args
            counts.update(a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs))
            counts.update(a.arg for a in (args.vararg, args.kwarg) if a is not None)
        for node in lexical_nodes(body):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                counts[node.name] += 1
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                counts[node.id] += 1
            elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                counts[node.name] += 1
            elif isinstance(node, ast.MatchMapping) and node.rest:
                counts[node.rest] += 1
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                counts.update(node.names)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for name in node.names:
                    if name.name == '*':
                        wildcard = True
                        continue
                    key = name.asname or (name.name.split('.')[0] if isinstance(node, ast.Import) else name.name)
                    counts[key] += 1
                    if node in direct:
                        if isinstance(node, ast.Import):
                            imports[key] = name.name if name.asname else key
                        elif not node.level and node.module:
                            imports[key] = f'{node.module}.{name.name}'
            elif node in direct and isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(node.value, ast.Call):
                    assigns.extend((t.id, node.value.func) for t in targets if isinstance(t, ast.Name))
        bindings[scope] = ({name: imports.get(name, '') if count == 1 and not wildcard else ''
                            for name, count in counts.items()}, wildcard)
        for key, constructor in assigns:
            if counts[key] == 1 and not wildcard:
                name = dotted(constructor, scope)
                if name in _CONSTRUCTORS:
                    bindings[scope][0][key] = {"tarfile.open": "tarfile.TarFile", "requests.sessions.Session": "requests.Session"}.get(name, name)

    def dotted(node, scope):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ''
        key = node.id
        while scope is not None:
            local, wildcard = bindings[scope]
            if key in local:
                return '.'.join([local[key], *reversed(parts)]) if local[key] else ''
            if wildcard:
                return ''
            scope = parents[scope]
        # Preserve qualified syntactic review for unresolved external names.
        return '.'.join([key, *reversed(parts)])

    def walk(node, scope):
        scopes[node] = scope
        if isinstance(node, _SCOPE):
            # Defaults, decorators and class bases execute in the enclosing scope.
            parent = parents[scope] if isinstance(scope, ast.ClassDef) and isinstance(node, _FUNCTION) else scope
            body = [node.body] if isinstance(node, ast.Lambda) else node.body
            collect(node, body, parent)
            for field, value in ast.iter_fields(node):
                for child in value if isinstance(value, list) else [value]:
                    if isinstance(child, ast.AST):
                        walk(child, node if field == 'body' else scope)
        elif isinstance(node, _COMP):
            # Conservative: targets shadow enclosing names inside comprehensions.
            bindings[node] = ({n.id: '' for gen in node.generators for n in ast.walk(gen.target)
                               if isinstance(n, ast.Name)}, False)
            parents[node] = scope
            for child in ast.iter_child_nodes(node):
                walk(child, node)
        else:
            for child in ast.iter_child_nodes(node):
                walk(child, scope)

    collect(source.tree, source.tree.body, None)
    walk(source.tree, source.tree)
    return lambda node: dotted(node, scopes.get(node, source.tree))
