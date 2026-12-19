"""Offline credential candidates; never return literal values or fingerprints."""
import ast
from collections import Counter
import math
import re

from ..model import Finding

SENSITIVE = {"password", "passwd", "api_key", "access_token", "secret_key", "client_secret",
             "token", "private_key", "refresh_token", "secret", "authorization"}
FORMATS = (
    re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{15,255}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,255}"),
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")


def sensitive(name):
    name = name.lower().replace("-", "_")
    return any(name == key or name.endswith("_" + key) for key in SENSITIVE)


def entropy(value):
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())


def candidate(value, named):
    if not isinstance(value, str) or not value.strip():
        return False
    if any(pattern.fullmatch(value) for pattern in FORMATS) or PRIVATE_KEY.search(value):
        return True
    if not named or len(value) < 8:
        return False
    normalized = value.strip().lower()
    if (normalized in {"changeme", "change-me", "your-token", "your_api_key", "placeholder", "********"}
            or normalized.startswith(("${", "<", "your_", "your-", "example_", "example-"))):
        return False
    # Retain short legacy credential checks; long generic names need stronger evidence.
    return named == "legacy" or (len(value) >= 16 and entropy(value) >= 3.2)


def findings(source):
    names = {}
    legacy = {"password", "passwd", "api_key", "access_token", "secret_key", "client_secret"}
    def bind(value, key):
        if isinstance(value, ast.Constant) and isinstance(key, str) and sensitive(key):
            key = key.lower().replace("-", "_")
            names[id(value)] = "legacy" if any(key == k or key.endswith("_" + k) for k in legacy) else "generic"
    for node in source.nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                key = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else None
                bind(node.value, key)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            positional = [*node.args.posonlyargs, *node.args.args]
            for argument, value in zip(positional[len(positional) - len(node.args.defaults):], node.args.defaults):
                bind(value, argument.arg)
            for argument, value in zip(node.args.kwonlyargs, node.args.kw_defaults):
                bind(value, argument.arg)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                bind(value, key.value if isinstance(key, ast.Constant) else None)
        elif isinstance(node, ast.keyword):
            bind(node.value, node.arg)
    seen = set()
    for node in source.nodes:
        if isinstance(node, ast.Constant) and candidate(node.value, names.get(id(node))):
            if node.lineno not in seen:
                seen.add(node.lineno)
                yield Finding("DC208", "security", "medium", source.path, node.lineno,
                              "Possible hardcoded credential literal (name or format heuristic).",
                              "Review locally; use a secret manager or environment configuration.", "medium")
