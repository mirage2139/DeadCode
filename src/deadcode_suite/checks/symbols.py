"""Conservative project-wide name references and Python lexical scope checks."""
import ast
import re
from pathlib import PurePosixPath

from ..discovery import Source
from ..model import Finding, ScanError


def _exempt(name: str) -> bool:
    return name.startswith("_") or name in {"main", "self", "cls", "setUp", "tearDown"} or name.startswith("test_")


def _references(sources: list[Source]) -> set[str]:
    """Overapproximate references, including aliases, attributes and string tokens."""
    names = set()
    for source in sources:
        for node in source.nodes:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.ImportFrom):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                names.update(re.findall(r"\b\w+\b", node.value))
    return names


def _definitions(source: Source, references: set[str]):
    if PurePosixPath(source.path).name == "__init__.py":
        return
    for node in source.tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if _exempt(node.name) or node.name in references or node.decorator_list:
            continue
        if isinstance(node, ast.ClassDef):
            # Inheritance and metaclasses may register classes implicitly.
            if node.bases or node.keywords:
                continue
            rule, kind = "DC105", "class"
        else:
            rule, kind = "DC104", "function"
        yield Finding(rule, "code", "low", source.path, node.lineno,
                      f"No project reference found to module-level {kind}: {node.name}",
                      "Review external callers, registration and dynamic access before removing.", "low")


def _scope_tables(table):
    pending = [table]
    while pending:
        current = pending.pop()
        if current.get_type() == "function":
            yield current
        pending.extend(current.get_children())


def _function_nodes(source: Source):
    return {(node.name, node.lineno): node for node in source.nodes
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _local_stores(function):
    """Only direct lexical-body assignments; do not enter nested scopes."""
    pending = list(reversed(function.body))
    positions = {}
    dynamic = False
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Named expressions inside comprehensions may bind outer names;
            # skip such stores rather than guessing their origin.
            continue
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                positions.setdefault(node.id, node.lineno)
            elif isinstance(node.ctx, ast.Load) and node.id in {"eval", "exec", "locals", "globals", "vars", "dir"}:
                dynamic = True
        pending.extend(reversed(list(ast.iter_child_nodes(node))))
    return positions, dynamic


def _captured(table) -> set[str]:
    names = set()
    pending = list(table.get_children())
    while pending:
        child = pending.pop()
        names.update(symbol.get_name() for symbol in child.get_symbols() if symbol.is_free())
        pending.extend(child.get_children())
    return names


def _locals(source: Source, table):
    functions = _function_nodes(source)
    for scope in _scope_tables(table):
        function = functions.get((scope.get_name(), scope.get_lineno()))
        if function is None:
            continue
        stores, dynamic = _local_stores(function)
        if dynamic:
            continue
        captured = _captured(scope)
        # Comprehension scopes differ across Python versions (including inlining).
        # Suppress a candidate if syntax contains any read in the function subtree;
        # nested shadowing may hide some genuine unused bindings, not invent one.
        reads = {n.id for n in ast.walk(function) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        arguments = {
            arg.arg: arg.lineno for arg in (
                *function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs,
                *([function.args.vararg] if function.args.vararg else []),
                *([function.args.kwarg] if function.args.kwarg else []),
            )
        }
        for symbol in scope.get_symbols():
            name = symbol.get_name()
            if _exempt(name) or name in captured or name in reads or symbol.is_referenced():
                continue
            if symbol.is_parameter() and name in arguments:
                # A signature can be part of a public or callback contract.
                if function.decorator_list:
                    continue
                yield Finding("DC107", "code", "low", source.path, arguments[name],
                              f"Parameter not read: {name} ({function.name})",
                              "Review signature compatibility; preserve required callback parameters.", "low")
            elif symbol.is_local() and not symbol.is_parameter() and symbol.is_assigned() and name in stores:
                yield Finding("DC106", "code", "low", source.path, stores[name],
                              f"Local variable not read: {name} ({function.name})",
                              "Review unused binding; preserve any required expression side effects.", "medium")


def analyze(sources: list[Source]):
    findings, errors = [], []
    references = _references(sources)
    for source in sources:
        findings.extend(_definitions(source, references))
        try:
            table = source.lexical_table
            findings.extend(_locals(source, table))
        except (SyntaxError, ValueError, RecursionError) as exc:
            errors.append(ScanError(source.path, f"cannot build symbol table ({type(exc).__name__})"))
    return findings, errors
