"""Additional conservative API security signals."""
import ast
from ..model import Finding

RULES = {
    "pickle.load": ("DC203", "high", "Deserialization may execute arbitrary code.", "Only deserialize trusted data or use a safe interchange format."),
    "pickle.loads": ("DC203", "high", "Deserialization may execute arbitrary code.", "Only deserialize trusted data or use a safe interchange format."),
    "dill.load": ("DC203", "high", "Deserialization may execute arbitrary code.", "Only deserialize trusted data or use a safe interchange format."),
    "dill.loads": ("DC203", "high", "Deserialization may execute arbitrary code.", "Only deserialize trusted data or use a safe interchange format."),

    "ctypes.CDLL": ("DC280", "low", "Native library loading requires trusted paths.", "Review trust boundaries and use appropriate security controls."),
    "importlib.util.spec_from_file_location": ("DC281", "low", "Dynamic module loading requires trusted paths.", "Review trust boundaries and use appropriate security controls."),
    "runpy.run_path": ("DC282", "low", "Execution of Python code from a path.", "Review trust boundaries and use appropriate security controls."),
    "code.InteractiveConsole": ("DC283", "low", "Interactive code execution interface.", "Review trust boundaries and use appropriate security controls."),
    "xml.dom.pulldom.parse": ("DC284", "low", "XML parsing requires resource and entity review.", "Review trust boundaries and use appropriate security controls."),
    "ssl.RAND_pseudo_bytes": ("DC285", "low", "Deprecated pseudorandom API.", "Review trust boundaries and use appropriate security controls."),
    "cryptography.hazmat.primitives.ciphers.modes.OFB": ("DC286", "low", "Unauthenticated OFB encryption mode.", "Review trust boundaries and use appropriate security controls."),
    "cryptography.hazmat.primitives.ciphers.modes.CFB": ("DC287", "low", "Unauthenticated CFB encryption mode.", "Review trust boundaries and use appropriate security controls."),
    "cryptography.hazmat.primitives.ciphers.modes.CTR": ("DC288", "low", "CTR encryption requires unique counters and authentication.", "Review trust boundaries and use appropriate security controls."),
    "cryptography.hazmat.primitives.ciphers.modes.CBC": ("DC289", "low", "CBC encryption requires authentication and safe IV handling.", "Review trust boundaries and use appropriate security controls."),
    "os.setuid": ("DC290", "low", "Process identity change requires privilege review.", "Review trust boundaries and use appropriate security controls."),
    "os.setgid": ("DC291", "low", "Process group identity change requires privilege review.", "Review trust boundaries and use appropriate security controls."),
    "os.mkfifo": ("DC292", "low", "Named pipe permissions and location require review.", "Review trust boundaries and use appropriate security controls."),
    "os.mknod": ("DC293", "low", "Special file creation requires privilege review.", "Review trust boundaries and use appropriate security controls."),
    "shutil.unpack_archive": ("DC294", "low", "Archive extraction requires trusted members and resource limits.", "Review trust boundaries and use appropriate security controls."),
    "zipfile.ZipFile.extractall": ("DC295", "low", "ZIP extraction requires resource and member validation.", "Review trust boundaries and use appropriate security controls."),
    "http.client.HTTPConnection": ("DC296", "low", "Plain HTTP connection lacks transport encryption.", "Review trust boundaries and use appropriate security controls."),
    "smtplib.SMTP": ("DC297", "low", "SMTP transport requires STARTTLS or trusted local transport.", "Review trust boundaries and use appropriate security controls."),
    "poplib.POP3": ("DC298", "low", "Plain POP3 transport requires encryption review.", "Review trust boundaries and use appropriate security controls."),
    "imaplib.IMAP4": ("DC299", "low", "Plain IMAP transport requires encryption review.", "Review trust boundaries and use appropriate security controls."),
    "paramiko.AutoAddPolicy": ("DC229", "medium", "Unknown SSH host keys accepted automatically.", "Verify host keys against a trusted store."),
    "paramiko.WarningPolicy": ("DC229", "medium", "Unknown SSH host keys accepted with a warning.", "Reject unknown host keys."),
    "django.utils.safestring.mark_safe": ("DC230", "low", "HTML escaping bypassed.", "Review input trust and escape untrusted values."),
    "flask.render_template_string": ("DC231", "low", "Dynamic template source requires review.", "Use trusted templates and separate data arguments."),
    "logging.config.listen": ("DC232", "medium", "Logging configuration listener requires trust review.", "Avoid exposing configuration listeners."),
    "shelve.open": ("DC233", "low", "Shelf data uses pickle deserialization.", "Open trusted shelf files only."),
    "torch.load": ("DC234", "low", "Model deserialization requires trust review.", "Use trusted artifacts and weights_only where supported."),
    "pickle.Unpickler": ("DC203", "high", "Pickle deserialization API.", "Deserialize trusted data only."),
    "jsonpickle.decode": ("DC238", "medium", "Object deserialization requires trust review.", "Use validated JSON data without object reconstruction."),
    "pandas.read_pickle": ("DC238", "medium", "Pickle-backed data loading.", "Load trusted artifacts only."),
    "joblib.load": ("DC238", "medium", "Pickle-backed object loading.", "Load trusted artifacts only."),
    "xml.sax.parse": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit resources and use hardened parsing."),
    "xml.sax.parseString": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit resources and use hardened parsing."),
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES": ("DC222", "medium", "Legacy TripleDES cipher.", "Use modern authenticated encryption."),
    "Crypto.Cipher.DES3.new": ("DC222", "medium", "Legacy TripleDES cipher.", "Use modern authenticated encryption."),
    "os.execvp": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "os.execlp": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "os.execvpe": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "os.execlpe": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "os.spawnvp": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "os.spawnvpe": ("DC239", "low", "Executable lookup uses PATH.", "Use a trusted absolute executable path."),
    "http.server.HTTPServer": ("DC240", "low", "Basic HTTP server is not production hardened.", "Use a production server for untrusted traffic."),
    "http.server.ThreadingHTTPServer": ("DC240", "low", "Basic HTTP server is not production hardened.", "Use a production server for untrusted traffic."),
    "werkzeug.debug.DebuggedApplication": ("DC241", "medium", "Interactive debug middleware requires isolation.", "Disable debug middleware in production."),
    "pdb.set_trace": ("DC242", "low", "Interactive debugger breakpoint.", "Remove production breakpoints."),
    "builtins.breakpoint": ("DC242", "low", "Interactive debugger breakpoint.", "Remove production breakpoints."),
    "breakpoint": ("DC242", "low", "Interactive debugger breakpoint.", "Remove production breakpoints."),
    "ssl._create_stdlib_context": ("DC243", "medium", "Private TLS context factory requires verification review.", "Use ssl.create_default_context."),
    "os.chroot": ("DC244", "low", "chroot alone is not a security sandbox.", "Use layered isolation and least privilege."),
    "os.system": ("DC219", "medium", "Shell command execution.", "Prefer subprocess with an explicit argument list."),
    "os.popen": ("DC219", "medium", "Shell command execution.", "Prefer subprocess with an explicit argument list."),
    "subprocess.getoutput": ("DC219", "medium", "Shell command execution.", "Prefer subprocess with an explicit argument list."),
    "subprocess.getstatusoutput": ("DC219", "medium", "Shell command execution.", "Prefer subprocess with an explicit argument list."),
    "telnetlib.Telnet": ("DC220", "medium", "Telnet does not encrypt transport.", "Use an authenticated encrypted protocol."),
    "ftplib.FTP": ("DC220", "medium", "Plain FTP does not encrypt transport.", "Use SFTP or verified FTPS."),
    "ssl.wrap_socket": ("DC221", "medium", "Legacy TLS wrapping API.", "Use a correctly configured SSLContext."),
    "Crypto.Cipher.DES.new": ("DC222", "high", "Obsolete DES cipher.", "Use authenticated modern encryption."),
    "Crypto.Cipher.ARC4.new": ("DC222", "high", "Obsolete RC4 cipher.", "Use authenticated modern encryption."),
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4": ("DC222", "high", "Obsolete RC4 cipher.", "Use authenticated modern encryption."),
    "cryptography.hazmat.primitives.ciphers.modes.ECB": ("DC223", "medium", "ECB mode reveals plaintext patterns.", "Use authenticated encryption with unique nonces."),
    "xml.etree.ElementTree.parse": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit input resources and consider defusedxml."),
    "xml.etree.ElementTree.fromstring": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit input resources and consider defusedxml."),
    "xml.dom.minidom.parse": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit input resources and consider defusedxml."),
    "xml.dom.minidom.parseString": ("DC224", "low", "XML parser requires untrusted-input review.", "Limit input resources and consider defusedxml."),
    "marshal.load": ("DC214", "medium", "Unsafe deserialization of untrusted data.", "Use a validated interchange format."),
    "marshal.loads": ("DC214", "medium", "Unsafe deserialization of untrusted data.", "Use a validated interchange format."),
    "yaml.unsafe_load": ("DC214", "high", "Unsafe YAML deserialization.", "Use yaml.safe_load."),
    "yaml.full_load": ("DC214", "low", "YAML full loader requires trusted input review.", "Prefer yaml.safe_load for untrusted input."),
    "tempfile.mktemp": ("DC215", "medium", "Race-prone temporary filename creation.", "Use mkstemp or NamedTemporaryFile."),
    "random.randbytes": ("DC216", "low", "Non-cryptographic random bytes.", "Use secrets.token_bytes for security-sensitive randomness."),
    "jinja2.Template": ("DC217", "low", "Direct template construction; review template trust and escaping.", "Use trusted templates and appropriate autoescaping."),
}

def analyze(source, resolve, *, bandit_review=False):
    parents = {child: node for node in source.nodes for child in ast.iter_child_nodes(node)}
    for node in source.nodes:
        if not isinstance(node, ast.Call):
            continue
        name = resolve(node.func)
        rule = RULES.get(name)
        if name == "markupsafe.Markup":
            value = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "s"), None)
            if value is not None and not isinstance(value, ast.Constant):
                rule = ("DC230", "medium", "Dynamic value explicitly marked as safe HTML.", "Escape untrusted values.")
        if name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), node.args[1] if len(node.args) > 1 else None)
            if loader is not None and resolve(loader) in {"yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader"}:
                rule = ("DC214", "high", "Unsafe YAML loader selected.", "Use yaml.SafeLoader or yaml.safe_load.")
        if name in {"hashlib.pbkdf2_hmac"}:
            count = node.args[3] if len(node.args) > 3 else next((k.value for k in node.keywords if k.arg == "iterations"), None)
            if isinstance(count, ast.Constant) and type(count.value) is int and count.value < 10000:
                rule = ("DC218", "medium", "Very low PBKDF2 iteration count.", "Choose a current algorithm-specific work factor.")
        if name in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.options", "requests.request"}:
            if not any(k.arg in {"timeout", None} for k in node.keywords):
                rule = ("DC225", "low", "HTTP request has no explicit timeout.", "Set bounded connect and read timeouts.")
        if name == "ssl.SSLContext" and node.args and resolve(node.args[0]) in {"ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1"}:
            rule = ("DC226", "high", "Obsolete TLS protocol selected.", "Require modern TLS versions.")
        if name in ("os.chmod", "os.fchmod", "os.lchmod"):
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            if isinstance(mode, ast.Constant) and type(mode.value) is int and mode.value & 0o032:
                rule = ("DC227", "medium", "Group/world write or world execute permission requested.", "Grant only necessary file permissions.")
        if name == "jinja2.Environment" and any(k.arg == "autoescape" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            rule = ("DC228", "medium", "Template autoescaping explicitly disabled.", "Enable appropriate autoescaping for HTML templates.")
        if name == "jwt.decode":
            for keyword in node.keywords:
                if keyword.arg == "options" and isinstance(keyword.value, ast.Dict):
                    if any(isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False for k, v in zip(keyword.value.keys, keyword.value.values)):
                        rule = ("DC235", "high", "JWT signature verification explicitly disabled.", "Verify signatures with trusted keys and allowed algorithms.")
        if name == "uvicorn.run" and any(k.arg == "reload" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            rule = ("DC236", "low", "Development auto-reload enabled.", "Disable reload in production.")
        if name == "torch.load" and any(k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            rule = ("DC234", "high", "Full model object deserialization explicitly enabled.", "Use weights_only=True where supported.")
        if name == "lxml.etree.XMLParser" and any(k.arg == "resolve_entities" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            rule = ("DC237", "medium", "XML entity resolution explicitly enabled.", "Disable entity resolution for untrusted XML.")
        if name in {"uvicorn.run", "flask.Flask.run"} and any(k.arg == "host" and isinstance(k.value, ast.Constant) and k.value.value in {"0.0.0.0", "::"} for k in node.keywords):
            rule = ("DC245", "low", "Server explicitly bound to all interfaces.", "Restrict network exposure as appropriate.")
        if name == "hashlib.new" and not any(k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords) and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value in ("md5", "sha1"):
            rule = ("DC246", "low", "Legacy hash algorithm selected by name.", "Use modern hashes for security-sensitive operations.")
        if name == "subprocess.Popen" and any(k.arg == "preexec_fn" for k in node.keywords):
            rule = ("DC247", "low", "preexec_fn can deadlock in threaded applications.", "Use supported subprocess configuration arguments.")
        if name == "tarfile.TarFile.extractall" and not any(k.arg in {"filter", None} for k in node.keywords):
            rule = ("DC248", "low", "Archive extraction without explicit filter; defaults depend on Python version.", "Use filter='data' where supported and validate archive limits.")
        if name == "logging.config.listen" and any(k.arg == "verify" and not (isinstance(k.value, ast.Constant) and k.value.value is None) for k in node.keywords):
            rule = None
        if name == "torch.load" and any(k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            rule = None
        if name in ("paramiko.AutoAddPolicy", "paramiko.WarningPolicy"):
            parent = parents.get(node)
            if isinstance(parent, ast.keyword):
                parent = parents.get(parent)
            if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute) and parent.func.attr == "set_missing_host_key_policy":
                rule = None  # DC746 reports the actual policy setting.
        if name == "jsonpickle.decode" and any(k.arg == "safe" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            rule = ("DC238", "high", "Object deserialization explicitly disables safe mode.", "Avoid unsafe object reconstruction.")
        if rule:
            identifier, severity, message, recommendation = rule
            yield Finding(identifier, "security", severity, source.path, node.lineno, message, recommendation, "medium")

    from .security_config import analyze as config_analyze
    yield from config_analyze(source, resolve, bandit_review=bandit_review)
