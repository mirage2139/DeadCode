"""Additional conservative API security signals."""
import ast
from ..model import Finding

RULES = {
    "marshal.load": ("DC214", "medium", "Unsafe deserialization of untrusted data.", "Use a validated interchange format."),
    "marshal.loads": ("DC214", "medium", "Unsafe deserialization of untrusted data.", "Use a validated interchange format."),
    "yaml.unsafe_load": ("DC214", "high", "Unsafe YAML deserialization.", "Use yaml.safe_load."),
    "yaml.full_load": ("DC214", "low", "YAML full loader requires trusted input review.", "Prefer yaml.safe_load for untrusted input."),
    "tempfile.mktemp": ("DC215", "medium", "Race-prone temporary filename creation.", "Use mkstemp or NamedTemporaryFile."),
    "random.randbytes": ("DC216", "low", "Non-cryptographic random bytes.", "Use secrets.token_bytes for security-sensitive randomness."),
    "jinja2.Template": ("DC217", "low", "Direct template construction; review template trust and escaping.", "Use trusted templates and appropriate autoescaping."),
}

def analyze(source, resolve):
    for node in source.nodes:
        if not isinstance(node, ast.Call):
            continue
        name = resolve(node.func)
        rule = RULES.get(name)
        if name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), node.args[1] if len(node.args) > 1 else None)
            if loader is not None and resolve(loader) in {"yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader"}:
                rule = ("DC214", "high", "Unsafe YAML loader selected.", "Use yaml.SafeLoader or yaml.safe_load.")
        if name in {"hashlib.pbkdf2_hmac"}:
            count = node.args[3] if len(node.args) > 3 else next((k.value for k in node.keywords if k.arg == "iterations"), None)
            if isinstance(count, ast.Constant) and type(count.value) is int and count.value < 10000:
                rule = ("DC218", "medium", "Very low PBKDF2 iteration count.", "Choose a current algorithm-specific work factor.")
        if rule:
            identifier, severity, message, recommendation = rule
            yield Finding(identifier, "security", severity, source.path, node.lineno, message, recommendation, "medium")
