"""Small conservative, syntactic code-quality rules."""
import ast

from ..config import Config
from ..discovery import Source
from ..model import Finding


def analyze(source: Source, config: Config):
    def finding(rule, node, message, recommendation, confidence="high"):
        return Finding(rule, "code", "low", source.path, node.lineno,
                       message, recommendation, confidence)

    # A same-name reference anywhere in the file suppresses the heuristic.
    # Restrict to module imports and skip package re-exports / explicit aliases.
    referenced = {n.id for n in ast.walk(source.tree)
                  if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    strings = {n.value for n in ast.walk(source.tree)
               if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    dynamic = any(isinstance(n, ast.Name) and n.id in {"globals", "locals", "eval", "exec"}
                  for n in ast.walk(source.tree))
    if not source.path.endswith("__init__.py"):
        for node in source.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and node.module == "__future__":
                    continue
                for alias in node.names:
                    name = alias.asname or alias.name.split(".")[0]
                    if (name != "*" and alias.asname != alias.name
                            and name not in referenced and not any(name in s for s in strings)):
                        yield finding("DC101", node, f"Possibly unused module import: {name}",
                                      "Check side effects, dynamic access and public exports before removing.",
                                      "low" if dynamic else "medium")

    for owner in ast.walk(source.tree):
        for _, body in ast.iter_fields(owner):
            if not isinstance(body, list) or not body or not all(isinstance(n, ast.stmt) for n in body):
                continue
            terminated = False
            for node in body:
                if terminated:
                    yield finding("DC102", node, "Statement follows an unconditional terminator.",
                                  "Review or remove the unreachable statement.")
                    break
                terminated = isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue))

    for node in ast.walk(source.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        complexity = 1
        pending = list(node.body)
        while pending:
            child = pending.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler)):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1
            elif isinstance(child, ast.comprehension):
                complexity += 1 + len(child.ifs)
            elif isinstance(child, ast.Match):
                complexity += max(0, len(child.cases) - 1) + sum(c.guard is not None for c in child.cases)
            pending.extend(ast.iter_child_nodes(child))
        if complexity > config.complexity_threshold:
            yield finding("DC103", node, f"{node.name}: estimated branching complexity {complexity}.",
                          "Consider splitting complex control flow into testable functions.")
