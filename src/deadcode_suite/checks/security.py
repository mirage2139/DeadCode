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
                names = {child.id.lower() for child in ast.walk(node) if isinstance(child, ast.Name)}
                names.update(child.attr.lower() for child in ast.walk(node) if isinstance(child, ast.Attribute))
                if any(n in {"password", "passwd", "pwd", "passphrase"} or n.endswith(("_password", "_passwd", "_passphrase")) for n in names):
                    yield issue("DC209", node, "Legacy fast hash applied to a password-like value.",
                                "Use a dedicated password hashing algorithm such as Argon2id or scrypt.", "high")
                else:
                    yield issue("DC204", node, "Legacy hash algorithm; review security usage.",
                                "Use a modern algorithm for security-sensitive hashing.", "low")
            if (name.startswith("requests.") or name.startswith("httpx.")) and any(
                k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False
                for k in node.keywords
            ):
                yield issue("DC206", node, "HTTP certificate verification explicitly disabled.",
                            "Enable certificate verification and configure trusted CA certificates.", "high")
            if name == "ssl._create_unverified_context":
                yield issue("DC206", node, "Unverified TLS context created.",
                            "Use a default verified SSL context.", "high")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"} and node.args:
                query = node.args[0]
                if isinstance(query, ast.JoinedStr) or (
                    isinstance(query, ast.BinOp) and isinstance(query.op, (ast.Mod, ast.Add))
                ) or (
                    isinstance(query, ast.Call) and isinstance(query.func, ast.Attribute)
                    and query.func.attr == "format"
                ):
                    yield issue("DC207", node, "Potential dynamically constructed database query.",
                                "Use parameterized queries; review whether this is a database call.")
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            yield issue("DC205", node, "Bare exception handler catches termination signals too.",
                        "Catch specific expected exception types.", "low")
        if isinstance(node, ast.ExceptHandler) and node.body and all(isinstance(stmt, ast.Pass) for stmt in node.body):
            yield issue("DC210", node, "Exception handler silently suppresses the exception.",
                        "Handle the expected failure explicitly or re-raise; log safely when appropriate.", "low")
        # Scope of this heuristic is deliberately narrow; never emit literal values.
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant):
            value = node.value.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, str) and len(value) >= 8 and value.strip():
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    key = target.id.lower()
                    if key in {"password", "passwd", "api_key", "access_token", "secret_key", "client_secret"} or key.endswith(("_password", "_api_key", "_access_token", "_secret_key", "_client_secret")):
                        yield issue("DC208", node, "Possible hardcoded credential in a sensitive variable.",
                                    "Check the literal; use a secret manager or environment configuration.", "medium")
                        break
