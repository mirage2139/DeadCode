"""Syntactic security signals, not proof of exploitability."""
import ast

from ..discovery import Source
from ..model import Finding


def analyze(source: Source):
    aliases = {}
    for node in source.tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = (
                    item.name if item.asname else item.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    def resolve(node):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{resolve(node.value)}.{node.attr}"
        return ""

    def issue(rule, node, message, recommendation, severity="medium"):
        return Finding(rule, "security", severity, source.path, node.lineno,
                       message, recommendation, "medium")

    for node in ast.walk(source.tree):
        if isinstance(node, ast.Call):
            name = resolve(node.func)
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                yield issue("DC201", node, "Dynamic code execution call.",
                            "Avoid executing untrusted input; use a constrained parser.", "high")
            if name.startswith("subprocess.") and any(
                k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                for k in node.keywords
            ):
                yield issue("DC202", node, "Subprocess invoked with shell=True.",
                            "Pass an argument list and use shell=False.")
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads"}:
                yield issue("DC203", node, "Deserialization may execute arbitrary code.",
                            "Only deserialize trusted data or use a safe interchange format.", "high")
            if name in {"hashlib.md5", "hashlib.sha1"}:
                yield issue("DC204", node, "Legacy hash algorithm; review security usage.",
                            "Use a modern algorithm for security-sensitive hashing.", "low")
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            yield issue("DC205", node, "Bare exception handler catches termination signals too.",
                        "Catch specific expected exception types.", "low")
