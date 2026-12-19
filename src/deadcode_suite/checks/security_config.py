"""Configuration and import checks inspired by common SAST categories."""
import ast
from ..model import Finding

IMPORTS = {
    "telnetlib": ("DC249", "low", "Plaintext Telnet module imported."),
    "pickle": ("DC250", "low", "Pickle module imported; review deserialization trust."),
    "dill": ("DC250", "low", "Object deserialization module imported."),
    "marshal": ("DC250", "low", "Marshal module imported; review input trust."),
    "xmlrpc.server": ("DC251", "low", "XML-RPC server imported; review exposure and parser limits."),
}

def analyze(source, resolve):
    def issue(rule, node, severity, message, recommendation):
        return Finding(rule, "security", severity, source.path, node.lineno, message, recommendation, "medium")

    for node in source.nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if not node.level else []
            for name in set(names):
                if name in IMPORTS:
                    rule, severity, message = IMPORTS[name]
                    yield issue(rule, node, severity, message, "Review usage and prefer safer alternatives where appropriate.")
        if isinstance(node, ast.Assert):
            yield issue("DC252", node, "low", "Assertion can be removed by optimized Python execution.", "Do not use assert for security enforcement.")
        if isinstance(node, ast.Call):
            name = resolve(node.func)
            kw = {k.arg: k.value for k in node.keywords}
            def literal(key, expected):
                value = kw.get(key)
                return isinstance(value, ast.Constant) and type(value.value) is type(expected) and value.value == expected
            if name in {"flask.Flask", "werkzeug.serving.run_simple"} and (literal("use_debugger", True) or literal("use_evalex", True)):
                yield issue("DC253", node, "high", "Interactive web debugger explicitly enabled.", "Disable interactive debugging in production.")
            if name in {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "httpx.request"} and literal("timeout", None):
                yield issue("DC255", node, "medium", "HTTP timeout explicitly disabled.", "Use bounded timeouts.")
            if name == "logging.basicConfig" and literal("level", "DEBUG"):
                yield issue("DC257", node, "low", "Debug logging may expose sensitive data.", "Review production logging and redact sensitive fields.")
            if name == "http.cookiejar.Cookie" and literal("secure", False):
                yield issue("DC258", node, "low", "Cookie explicitly lacks secure transport restriction.", "Set Secure for sensitive HTTPS cookies.")
            if name == "django.middleware.csrf.csrf_exempt" or name == "django.views.decorators.csrf.csrf_exempt":
                yield issue("DC259", node, "medium", "CSRF protection explicitly bypassed.", "Require CSRF protection for cookie-authenticated state changes.")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                if resolve(decorator) == "django.views.decorators.csrf.csrf_exempt":
                    yield issue("DC259", decorator, "medium", "CSRF protection explicitly bypassed.", "Review authentication and require CSRF protection where applicable.")
