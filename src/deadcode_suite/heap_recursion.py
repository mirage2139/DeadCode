"""Recognize tail-only recursive corridors that cannot change the heap."""
import ast


def direct_tail_sites(analysis, fn):
    """Return possible pure tail call sites, or an empty set on unproved syntax.

    No allocations, writes, user truthiness, overloaded operators, cleanup,
    unknown argument evaluation, or work on the result of a recursive call.
    Every edge of the repeated context must independently pass this check.
    Ordinary calls along non-cyclic exits still use the heap interpreter.
    """
    args = fn.node.args
    parameters = {n.arg for n in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    sites = set()

    def atom(expr):
        analysis.tick()
        return (isinstance(expr, ast.Constant)
                or isinstance(expr, ast.Name) and expr.id in parameters)

    todo = list(fn.node.body)
    while todo:
        analysis.tick()
        stmt = todo.pop()
        if isinstance(stmt, ast.If):
            test = stmt.test
            if not isinstance(test, ast.Constant):
                if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                        and isinstance(test.ops[0], (ast.Is, ast.IsNot))
                        and atom(test.left) and atom(test.comparators[0])):
                    return frozenset()
            todo.extend(stmt.body)
            todo.extend(stmt.orelse)
        elif isinstance(stmt, ast.Return):
            expr = stmt.value
            if expr is None or atom(expr):
                continue
            if not (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
                    and expr.func.id not in fn.local_names
                    and all(atom(arg) for arg in expr.args)
                    and all(kw.arg is not None and atom(kw.value) for kw in expr.keywords)):
                return frozenset()
            sites.add(id(expr))
        elif not (isinstance(stmt, ast.Pass) or isinstance(stmt, ast.Expr)
                  and isinstance(stmt.value, ast.Constant)):
            return frozenset()
    return frozenset(sites)
