"""Additional conservative API security signals."""
import ast
from ..model import Finding

RULES = {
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
        if name in {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head", "requests.options", "requests.request"}:
            if not any(k.arg in {"timeout", None} for k in node.keywords):
                rule = ("DC225", "low", "HTTP request has no explicit timeout.", "Set bounded connect and read timeouts.")
        if name == "ssl.SSLContext" and node.args and resolve(node.args[0]) in {"ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1"}:
            rule = ("DC226", "high", "Obsolete TLS protocol selected.", "Require modern TLS versions.")
        if name == "os.chmod":
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            if isinstance(mode, ast.Constant) and type(mode.value) is int and mode.value & 0o002:
                rule = ("DC227", "medium", "World-writable permission requested.", "Grant only necessary file permissions.")
        if name == "jinja2.Environment" and any(k.arg == "autoescape" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            rule = ("DC228", "medium", "Template autoescaping explicitly disabled.", "Enable appropriate autoescaping for HTML templates.")
        if rule:
            identifier, severity, message, recommendation = rule
            yield Finding(identifier, "security", severity, source.path, node.lineno, message, recommendation, "medium")
