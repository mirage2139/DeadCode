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

    # Restrict settings checks to conventional Django settings modules.
    from pathlib import PurePosixPath
    filename = PurePosixPath(str(source.path).replace("\\", "/"))
    is_settings = filename.name == "settings.py" or "settings" in filename.parts[:-1]
    if is_settings:
        settings = {
            "DEBUG": (True, "DC260", "medium", "Django debug mode enabled."),
            "SESSION_COOKIE_SECURE": (False, "DC261", "medium", "Session cookie secure flag disabled."),
            "CSRF_COOKIE_SECURE": (False, "DC262", "low", "CSRF cookie secure flag disabled."),
            "SESSION_COOKIE_HTTPONLY": (False, "DC263", "medium", "Session cookie HttpOnly disabled."),
            "SECURE_SSL_REDIRECT": (False, "DC264", "low", "Application HTTPS redirect disabled; review proxy configuration."),
            "SECURE_HSTS_SECONDS": (0, "DC265", "low", "HSTS disabled at application level."),
        }
        for node in getattr(source, 'tree', ast.Module(body=[], type_ignores=[])).body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                spec = settings.get(target.id)
                if spec and isinstance(node.value, ast.Constant):
                    expected, rule, severity, message = spec
                    if type(node.value.value) is type(expected) and node.value.value == expected:
                        yield issue(rule, node, severity, message, "Review production settings and enforce appropriate security controls.")
                if target.id == "ALLOWED_HOSTS" and isinstance(node.value, (ast.List, ast.Tuple)):
                    if any(isinstance(item, ast.Constant) and item.value == "*" for item in node.value.elts):
                        yield issue("DC266", node, "medium", "Django accepts arbitrary Host headers.", "Restrict allowed hosts or enforce validation at a trusted proxy.")
    for node in source.nodes:
        if not isinstance(node, ast.Call):
            continue
        name = resolve(node.func)
        kw = {k.arg: k.value for k in node.keywords}
        if name == "ssl.create_default_context":
            continue
        if name == "urllib.request.urlopen" and isinstance(kw.get("context"), ast.Call):
            if resolve(kw["context"].func) == "ssl._create_unverified_context":
                yield issue("DC267", node, "high", "URL request uses an unverified TLS context.", "Use verified TLS.")
        if name == "jwt.encode" and isinstance(kw.get("algorithm"), ast.Constant) and kw["algorithm"].value == "none":
            yield issue("DC268", node, "medium", "Unsigned JWT explicitly requested.", "Use an appropriate signing algorithm for authentication tokens.")
        if name == "hashlib.scrypt" and isinstance(kw.get("n"), ast.Constant) and type(kw["n"].value) is int and 0 < kw["n"].value < 1024:
            yield issue("DC269", node, "medium", "Very low scrypt work factor.", "Select current password hashing parameters for the deployment.")

        # Explicit literal keyword checks; dynamic values remain unknown.
        for rule, names, key, expected, severity, message, recommendation in (
            ("DC270", ("numpy.load",), "allow_pickle", True, "high", "NumPy pickle loading explicitly enabled.", "Disable pickle loading for untrusted arrays."),
            ("DC271", ("httpx.Client", "httpx.AsyncClient",), "verify", False, "high", "HTTP client TLS verification disabled.", "Enable certificate verification."),
            ("DC272", ("httpx.Client", "httpx.AsyncClient",), "timeout", None, "medium", "HTTP client timeout disabled.", "Configure bounded timeouts."),
            ("DC273", ("lxml.etree.XMLParser",), "huge_tree", True, "low", "XML parser resource restrictions relaxed.", "Keep parser resource limits for untrusted input."),
            ("DC274", ("lxml.etree.XMLParser",), "no_network", False, "medium", "XML parser network access enabled.", "Disable external network access for untrusted XML."),
            ("DC275", ("werkzeug.serving.run_simple",), "use_reloader", True, "low", "Development reloader enabled.", "Disable development features in production."),
            ("DC276", ("urllib3.PoolManager", "urllib3.ProxyManager",), "cert_reqs", "CERT_NONE", "high", "Certificate verification explicitly disabled.", "Require certificate verification."),
            ("DC277", ("requests.Session.request", "requests.Session.get", "requests.Session.post",), "verify", False, "high", "Session request TLS verification disabled.", "Enable certificate verification."),
            ("DC278", ("tarfile.TarFile.extractall", "tarfile.TarFile.extract",), "filter", "fully_trusted", "medium", "Archive extraction explicitly trusts all members.", "Use the data filter and validate archive limits."),
            ("DC279", ("flask.Flask.run",), "debug", True, "medium", "Flask debug mode explicitly enabled.", "Disable debug mode in production."),
        ):
            value = kw.get(key)
            if name in names and isinstance(value, ast.Constant) and type(value.value) is type(expected) and value.value == expected:
                yield issue(rule, node, severity, message, recommendation)
