"""Conservative recognition of ordinary type-only import guards."""
import ast

from deadcode_suite.resolution import global_bindings


def _global_writes(table):
    pending = list(table.get_children())
    names = set()
    while pending:
        scope = pending.pop()
        pending.extend(scope.get_children())
        names.update(symbol.get_name() for symbol in scope.get_symbols()
                     if symbol.is_declared_global() and (symbol.is_assigned() or symbol.is_imported()))
    return names


def _guard(node, aliases):
    """Report which arm of a supported top-level guard is type-only."""
    negated = isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)
    test = node.operand if negated else node
    if isinstance(test, ast.Name) and aliases.get(test.id) == "typing.TYPE_CHECKING":
        return "else" if negated else "body"
    if (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            and isinstance(test.value, ast.Name) and aliases.get(test.value.id) == "typing"):
        return "else" if negated else "body"
    return None


def has_type_checking_mutation(tree):
    """Recognize obvious writes to the flag, without inferring receiver identity."""
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and node.attr == "TYPE_CHECKING"
                and isinstance(node.ctx, (ast.Store, ast.Del))):
            return True
        if not isinstance(node, ast.Call) or len(node.args) < 2:
            continue
        function = node.func
        name = (function.id if isinstance(function, ast.Name) else
                function.attr if isinstance(function, ast.Attribute) else "")
        if (name in {"setattr", "delattr"} and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == "TYPE_CHECKING"):
            return True
    return False


def type_checking_branches(name, source):
    """Map branch body nodes to a line where a known type-checking test guards them.

    Only direct prior imports and single stable lexical bindings qualify.
    Unsupported or uncertain guards keep their imports in the normal graph.
    """
    if not any(isinstance(stmt, ast.If) for stmt in source.tree.body):
        return {}
    bindings = global_bindings(name, source, {})
    if not any(origin in {"typing", "typing.TYPE_CHECKING"} for origin in bindings.values()):
        return {}
    # Assignment expressions in comprehensions can write outside their
    # lexical traversal boundary. Reserving these names everywhere avoids
    # needing to reconstruct that scope, including on inlined comprehensions.
    walrus = {node.target.id for node in ast.walk(source.tree)
              if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name)}
    try:
        table = source.lexical_table
    except (SyntaxError, ValueError, RecursionError):
        return {}
    reserved = walrus | _global_writes(table)
    branches = {}
    aliases = {}
    for stmt in source.tree.body:
        if isinstance(stmt, ast.If):
            arm = _guard(stmt.test, aliases)
            if arm:
                children = stmt.body if arm == "body" else stmt.orelse
                branches.update((id(child), stmt.lineno) for child in children)
        elif isinstance(stmt, ast.Import):
            for item in stmt.names:
                key = item.asname or item.name
                if item.name == "typing" and bindings.get(key) == "typing" and key not in reserved:
                    aliases[key] = "typing"
        elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module == "typing":
            for item in stmt.names:
                key = item.asname or item.name
                if (item.name == "TYPE_CHECKING" and bindings.get(key) == "typing.TYPE_CHECKING"
                        and key not in reserved):
                    aliases[key] = "typing.TYPE_CHECKING"
    return branches
