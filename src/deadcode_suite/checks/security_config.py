"""Configuration and import checks inspired by common SAST categories."""
import ast
from ..model import Finding

IMPORTS = {
    "telnetlib": ("DC249", "low", "Plaintext Telnet module imported."),
    "pickle": ("DC250", "low", "Pickle module imported; review deserialization trust."),
    "dill": ("DC250", "low", "Object deserialization module imported."),
    "marshal": ("DC250", "low", "Marshal module imported; review input trust."),
    "xmlrpc": ("DC251", "low", "XML-RPC module imported; review exposure and parser limits."),
    "ftplib": ("DC2830", "low", "FTP module imported; review transport security."),
    "cPickle": ("DC250", "low", "Object deserialization module imported."),
    "shelve": ("DC250", "low", "Object deserialization module imported."),
    "xml.etree.cElementTree": ("DC2831", "low", "XML parser module imported; review untrusted input."),
    "xml.etree.ElementTree": ("DC2831", "low", "XML parser module imported; review untrusted input."),
    "xml.sax": ("DC2832", "low", "XML SAX parser imported; review untrusted input."),
    "xml.dom.expatbuilder": ("DC2833", "low", "XML parser imported; review untrusted input."),
    "xml.dom.minidom": ("DC2834", "low", "XML DOM parser imported; review untrusted input."),
    "xml.dom.pulldom": ("DC2835", "low", "XML DOM parser imported; review untrusted input."),
    "wsgiref.handlers.CGIHandler": ("DC2836", "low", "CGI handler imported; review request environment trust."),
    "twisted.web.twcgi.CGIScript": ("DC2836", "low", "CGI handler imported; review request environment trust."),
    "twisted.web.twcgi.CGIDirectory": ("DC2836", "low", "CGI handler imported; review request environment trust."),
    "pyghmi": ("DC2837", "low", "IPMI module imported; review transport security."),
}

# Adapted from PyCQA/Bandit 1.9.4 bandit/blacklists/calls.py (Apache-2.0).
# Modified for DeadCode qualified-name resolution and finding model.
BANDIT_CALL_REVIEW = (
    ("DC2810", "medium", ['urllib.request.urlopen', 'urllib.request.urlretrieve', 'urllib.request.URLopener', 'urllib.request.FancyURLopener', 'six.moves.urllib.request.urlopen', 'six.moves.urllib.request.urlretrieve', 'six.moves.urllib.request.URLopener', 'six.moves.urllib.request.FancyURLopener'], "URL opener requires scheme validation."),  # B310
    ("DC2812", "medium", ['xml.etree.cElementTree.parse', 'xml.etree.cElementTree.iterparse', 'xml.etree.cElementTree.fromstring', 'xml.etree.cElementTree.XMLParser'], "XML parser requires review for untrusted input."),  # B313
    ("DC2813", "medium", ['xml.etree.ElementTree.iterparse', 'xml.etree.ElementTree.XMLParser'], "XML parser requires review for untrusted input."),  # B314
    ("DC2814", "medium", ['xml.sax.expatreader.create_parser'], "XML parser requires review for untrusted input."),  # B315
    ("DC2815", "medium", ['xml.dom.expatbuilder.parse', 'xml.dom.expatbuilder.parseString'], "XML parser requires review for untrusted input."),  # B316
    ("DC2816", "medium", ['xml.sax.make_parser'], "XML parser requires review for untrusted input."),  # B317
    ("DC2818", "medium", ['xml.dom.pulldom.parseString'], "XML parser requires review for untrusted input."),  # B319
    # Copyright 2016 Hewlett-Packard Development Company, L.P.
    # Adapted from Bandit 1.9.4 (Apache-2.0).
    ("DC2820", "medium", ['shelve.DbfilenameShelf', 'jsonpickle.unpickler.decode', 'jsonpickle.unpickler.Unpickler'], "Object deserialization requires trusted input."),  # B301 subset
    ("DC2823", "medium", ['Crypto.Hash.MD2.new', 'Crypto.Hash.MD4.new', 'Crypto.Hash.MD5.new', 'Crypto.Hash.SHA.new', 'Cryptodome.Hash.MD2.new', 'Cryptodome.Hash.MD4.new', 'Cryptodome.Hash.MD5.new', 'Cryptodome.Hash.SHA.new', 'cryptography.hazmat.primitives.hashes.MD5', 'cryptography.hazmat.primitives.hashes.SHA1'], "Weak cryptographic hash requires review."),  # B303
    ("DC2824", "high", ['Crypto.Cipher.ARC2.new', 'Crypto.Cipher.Blowfish.new', 'Crypto.Cipher.XOR.new', 'Cryptodome.Cipher.ARC2.new', 'Cryptodome.Cipher.ARC4.new', 'Cryptodome.Cipher.Blowfish.new', 'Cryptodome.Cipher.DES.new', 'Cryptodome.Cipher.XOR.new', 'cryptography.hazmat.primitives.ciphers.algorithms.Blowfish', 'cryptography.hazmat.primitives.ciphers.algorithms.CAST5', 'cryptography.hazmat.primitives.ciphers.algorithms.IDEA', 'cryptography.hazmat.primitives.ciphers.algorithms.SEED'], "Legacy cipher requires replacement with modern cryptography."),  # B304
    ("DC2828", "low", ['random.Random', 'random.random', 'random.randrange', 'random.randint', 'random.choice', 'random.choices', 'random.uniform', 'random.triangular', 'random.sample', 'random.getrandbits'], "Noncryptographic randomness requires review in security contexts."),  # B311
    ("DC729", "medium", ['dill.Unpickler'], "Object deserialization requires trusted input."),  # B301 remaining
)

def analyze(source, resolve, *, bandit_review=False):
    def issue(rule, node, severity, message, recommendation):
        return Finding(rule, "security", severity, source.path, node.lineno, message, recommendation, "medium")

    parents = {child: node for node in source.nodes for child in ast.iter_child_nodes(node)}
    def direct_sql_sink(node):
        parent = parents.get(node)
        return isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute) and parent.func.attr in {"execute", "executemany"} and bool(parent.args) and parent.args[0] is node

    test_functions = [fn for fn in source.nodes if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and (fn.name.startswith("test_") or fn.name == "self_test")]
    # B613: inspect original source, including comments, not decoded string values.
    test_nodes = {node for fn in test_functions for node in ast.walk(fn)}
    for number, line in enumerate(getattr(source, "text", "").splitlines(), 1):
        if any(chr(c) in line for c in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200F)):
            yield Finding("DC773", "security", "high", source.path, number,
                          "Source contains bidirectional control characters.",
                          "Review potentially misleading source text.", "medium")
    for node in source.nodes:
        # Adapted from Bandit 1.9.4 B108 (Apache-2.0).
        # Copyright 2014 Hewlett-Packard Development Company, L.P.
        # Modified: use path boundaries to avoid matching unrelated names.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(node.value == root or node.value.startswith(root + "/") for root in ("/tmp", "/var/tmp", "/dev/shm")):
                yield issue("DC709", node, "medium", "Hardcoded shared temporary path requires review.", "Use tempfile APIs and avoid predictable shared temporary filenames.")
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [f"{node.module}.{a.name}" for a in node.names] if not node.level and node.module else []
            emitted = set()
            if bandit_review and any(name == "subprocess" or name.startswith("subprocess.") for name in names):
                yield issue("DC2843", node, "low", "Subprocess module imported (broad review policy).", "Review process calls and argument trust.")  # B404
            for name in sorted(set(names)):
                for prefix, (rule, severity, message) in IMPORTS.items():
                    if (name == prefix or name.startswith(prefix + ".")) and rule not in emitted:
                        emitted.add(rule)
                        yield issue(rule, node, severity, message, "Review usage and prefer safer alternatives where appropriate.")
                if name.startswith(tuple("Crypto." + suffix for suffix in ("Cipher", "Hash", "IO", "Protocol", "PublicKey", "Random", "Signature", "Util"))) and "DC2838" not in emitted:
                    emitted.add("DC2838")
                    yield issue("DC2838", node, "low", "Crypto namespace imported; verify the installed distribution is maintained.", "Prefer maintained cryptography packages; do not infer PyCrypto from namespace alone.")
        if isinstance(node, ast.ExceptHandler) and node.body and all(isinstance(stmt, ast.Continue) for stmt in node.body):
            yield issue("DC707", node, "low", "Exception handler silently continues the loop.", "Handle expected failures explicitly or record them safely.")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [v for v in node.args.kw_defaults if v is not None]
            if any(resolve(v) in ("ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1", "OpenSSL.SSL.SSLv2_METHOD", "OpenSSL.SSL.SSLv3_METHOD", "OpenSSL.SSL.TLSv1_METHOD", "OpenSSL.SSL.TLSv1_1_METHOD") for v in defaults):
                yield issue("DC743", node, "medium", "Obsolete TLS protocol used as function default.", "Default to modern TLS.")  # B503
        # Bandit B104-inspired literal review.
        if isinstance(node, ast.Constant) and node.value == "0.0.0.0" and not (isinstance(parents.get(node), ast.keyword) and parents[node].arg == "host" and isinstance(parents.get(parents[node]), ast.Call) and resolve(parents[parents[node]].func) in ("uvicorn.run", "flask.Flask.run")):
            yield issue("DC753", node, "medium", "Wildcard IPv4 address may expose a service.", "Review network binding and access controls.")
        # B608 subset: interpolated SQL expressions, not plain query literals.
        if isinstance(node, ast.JoinedStr) and not direct_sql_sink(node) and any(isinstance(v, ast.FormattedValue) for v in node.values):
            import re
            sql_text = " ".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
            if re.search(r"\b(?:select\s+.*\bfrom|delete\s+from|insert\s+into|update\s+.*\bset)\b", sql_text, re.I | re.S):
                yield issue("DC763", node, "medium", "Interpolated SQL expression requires review.", "Use parameterized SQL queries.")
        if isinstance(node, ast.BinOp) and not direct_sql_sink(node) and isinstance(node.op, (ast.Add, ast.Mod)):
            import re
            fragments = [v.value for v in ast.walk(node) if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            if re.search(r"\b(?:select\s+.*\bfrom|delete\s+from|insert\s+into|update\s+.*\bset)\b", " ".join(fragments), re.I | re.S) and (isinstance(node.op, ast.Mod) or any(isinstance(v, (ast.Name, ast.Call, ast.Attribute)) for v in ast.walk(node))):
                yield issue("DC772", node, "medium", "SQL assembled through string operators.", "Use parameterized SQL.")  # B608
        if isinstance(node, ast.Assert) and node not in test_nodes:
            yield issue("DC252", node, "low", "Assertion can be removed by optimized Python execution.", "Do not use assert for security enforcement.")
        if isinstance(node, ast.Call):
            name = resolve(node.func)
            for rule, severity, names, message in BANDIT_CALL_REVIEW:
                if name in names and not (name == "jsonpickle.unpickler.decode" and any(k.arg == "safe" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords)) and not (rule == "DC2810" and name == "urllib.request.urlopen" and any(k.arg == "context" and isinstance(k.value, ast.Call) and resolve(k.value.func) == "ssl._create_unverified_context" for k in node.keywords)):
                    yield issue(rule, node, severity, message, "Review input trust and use an appropriate secure API or configuration.")
            kw = {k.arg: k.value for k in node.keywords}
            # Adapted from Bandit 1.9.4 plugins (Apache-2.0).
            # SNMP: Copyright (c) 2018 SolarWinds, Inc.
            # Django SQL: Copyright (C) 2018 Victor Torre.
            # Weak keys: Copyright (c) 2015 VMware, Inc.
            # Jinja2: Copyright 2014 Hewlett-Packard Development Company, L.P.
            def arg(key, position):
                return kw.get(key, node.args[position] if len(node.args) > position else None)
            def string_literal(value):
                return isinstance(value, ast.Constant) and isinstance(value.value, str)
            if name == "pysnmp.hlapi.CommunityData":
                version = arg("mpModel", 2)
                if (version is None and None not in kw and not any(isinstance(a, ast.Starred) for a in node.args)) or (isinstance(version, ast.Constant) and type(version.value) is int and version.value in (0, 1)):
                    yield issue("DC730", node, "medium", "Legacy SNMP version selected.", "Use authenticated and encrypted SNMPv3.")  # B508
            if name == "pysnmp.hlapi.UsmUserData" and not any(isinstance(a, ast.Starred) for a in node.args) and None not in kw:
                privacy = arg("privKey", 2)
                if privacy is None or isinstance(privacy, ast.Constant) and privacy.value in (None, ""):
                    yield issue("DC731", node, "medium", "SNMPv3 privacy key absent.", "Configure authenticated encryption.")  # B509
            if name == "django.db.models.expressions.RawSQL":
                sql = arg("sql", 0)
                if sql is not None and not string_literal(sql):
                    yield issue("DC732", node, "medium", "Dynamic RawSQL expression requires review.", "Use parameterized SQL.")  # B611
            if isinstance(node.func, ast.Attribute) and node.func.attr == "extra" and any(isinstance(n, (ast.Import, ast.ImportFrom)) and (any(a.name.startswith("django") for a in n.names) if isinstance(n, ast.Import) else (n.module or "").startswith("django")) for n in source.nodes):
                where, tables, select = arg("where", 1), arg("tables", 3), arg("select", 0)
                unsafe = any(v is not None and not (isinstance(v, ast.List) and all(string_literal(e) for e in v.elts)) for v in (where, tables))
                unsafe = unsafe or (select is not None and not (isinstance(select, ast.Dict) and all(string_literal(e) for e in select.keys + select.values)))
                if unsafe:
                    yield issue("DC733", node, "medium", "Dynamic extra() SQL fragments require review.", "Use parameterized query expressions.")  # B610
            key_apis = {
                "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("key_size", 1),
                "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key": ("key_size", 0),
                "Crypto.PublicKey.RSA.generate": ("bits", 0),
                "Crypto.PublicKey.DSA.generate": ("bits", 0),
                "Cryptodome.PublicKey.RSA.generate": ("bits", 0),
                "Cryptodome.PublicKey.DSA.generate": ("bits", 0),
            }
            if name in key_apis:
                size = arg(*key_apis[name])
                if isinstance(size, ast.Constant) and type(size.value) is int and size.value < 2048:
                    yield issue("DC734", node, "high" if size.value < 1024 else "medium", "Weak RSA or DSA key size.", "Use appropriate modern key sizes.")  # B505 subset
            if name in ("jinja2.Environment", "jinja2.environment.Environment"):
                escaping = arg("autoescape", 16)
                if (escaping is None and None not in kw and not any(isinstance(a, ast.Starred) for a in node.args)) or (isinstance(escaping, ast.Constant) and (escaping.value is None or escaping.value is False and (name != "jinja2.Environment" or "autoescape" not in kw))):
                    yield issue("DC736", node, "high", "Jinja2 autoescaping absent or disabled.", "Enable context-appropriate autoescaping.")  # B701 subset
            # Bandit 1.9.4 adaptations (Apache-2.0); YAML: Rackspace, Inc. 2016.
            if name in ("yaml.load", "yaml.load_all"):
                loader = arg("Loader", 1)
                if (loader is None or resolve(loader) not in ("yaml.SafeLoader", "yaml.CSafeLoader")) and not (name == "yaml.load" and loader is not None and resolve(loader) in ("yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.CUnsafeLoader")):
                    yield issue("DC737", node, "medium", "YAML loader is not explicitly safe.", "Use safe_load or SafeLoader.")  # B506
            if name == "tarfile.TarFile.extractall":
                archive_filter = kw.get("filter")
                if ("filter" in kw or None in kw) and not (isinstance(archive_filter, ast.Constant) and archive_filter.value in ("data", "fully_trusted")) and not (archive_filter is not None and resolve(archive_filter) == "tarfile.data_filter"):
                    members = arg("members", 1)
                    severity = "high" if members is None else "low" if isinstance(members, ast.Call) else "medium"
                    yield issue("DC738", node, severity, "Archive extraction requires member validation.", "Use the data filter and validate archive members.")  # B202
            bad_protocols = {"ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1", "OpenSSL.SSL.SSLv2_METHOD", "OpenSSL.SSL.SSLv3_METHOD", "OpenSSL.SSL.TLSv1_METHOD", "OpenSSL.SSL.TLSv1_1_METHOD"}
            if name in ("ssl.wrap_socket", "OpenSSL.SSL.Context"):
                protocol = arg("ssl_version", 5) if name == "ssl.wrap_socket" else arg("method", 0)
                if protocol is not None and resolve(protocol) in bad_protocols:
                    yield issue("DC739", node, "high", "Obsolete SSL/TLS protocol selected.", "Require modern TLS.")  # B502 subset
            if name == "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key":
                curve = arg("curve", 0)
                if isinstance(curve, ast.Call) and resolve(curve.func) in {"cryptography.hazmat.primitives.asymmetric.ec.SECP192R1", "cryptography.hazmat.primitives.asymmetric.ec.SECT163K1", "cryptography.hazmat.primitives.asymmetric.ec.SECT163R2"}:
                    yield issue("DC740", node, "medium", "Weak elliptic curve selected.", "Use an appropriate modern elliptic curve.")  # B505 EC subset
            if name in {"django.utils.safestring.SafeText", "django.utils.safestring.SafeUnicode", "django.utils.safestring.SafeString", "django.utils.safestring.SafeBytes"}:
                value = arg("s", 0)
                if value is not None and not string_literal(value):
                    yield issue("DC741", node, "medium", "Dynamic value marked HTML-safe.", "Escape untrusted content.")  # B703 subset
            # Additional Bandit-inspired checks, adapted to qualified AST calls.
            if isinstance(node.func, ast.Attribute) and node.func.attr == "set_missing_host_key_policy":
                policy = arg("policy", 0)
                if isinstance(policy, ast.Call):
                    policy = policy.func
                if policy is not None and resolve(policy) in ("paramiko.AutoAddPolicy", "paramiko.WarningPolicy", "paramiko.client.AutoAddPolicy", "paramiko.client.WarningPolicy"):
                    yield issue("DC746", node, "high", "SSH policy accepts unknown host keys.", "Use RejectPolicy and trusted host keys.")  # B507
            security_flag = kw.get("usedforsecurity")
            nonsecurity = isinstance(security_flag, ast.Constant) and security_flag.value is False
            if name == "hashlib.new" and not nonsecurity:
                algorithm = arg("name", 0)
                if string_literal(algorithm) and algorithm.value.lower() in ("md4", "md5", "sha1") and not (node.args and string_literal(node.args[0]) and node.args[0].value in ("md5", "sha1")):
                    yield issue("DC748", node, "high", "Weak hash algorithm selected.", "Use a modern hash for security.")  # B324
            if name in ("crypt.crypt", "crypt.mksalt"):
                method = arg("salt", 1) if name == "crypt.crypt" else arg("method", 0)
                if method is not None and resolve(method) in ("crypt.METHOD_CRYPT", "crypt.METHOD_MD5", "crypt.METHOD_SHA256", "crypt.METHOD_SHA512"):
                    yield issue("DC749", node, "medium", "Legacy password hashing method selected.", "Use a modern password hashing scheme.")  # B324-inspired
            if isinstance(name, str) and (name.startswith("transformers.") and name.endswith(".from_pretrained") or name in ("huggingface_hub.hf_hub_download", "huggingface_hub.snapshot_download")):
                revision = kw.get("revision")
                model = arg("pretrained_model_name_or_path", 0)
                local = string_literal(model) and model.value.startswith(("./", "../", "/"))
                pinned = string_literal(revision) and 7 <= len(revision.value) <= 40 and all(c in "0123456789abcdefABCDEF" for c in revision.value)
                if string_literal(model) and not local and not pinned and (revision is None or isinstance(revision, ast.Constant)) and None not in kw:
                    yield issue("DC750", node, "medium", "Model or Hub download lacks a pinned commit.", "Pin downloads to a reviewed commit.")  # Hugging Face plugin subset
            if name in ("jinja2.Environment", "jinja2.environment.Environment"):
                escaping = arg("autoescape", 16)
                if escaping is not None and not isinstance(escaping, ast.Constant) and not (isinstance(escaping, ast.Call) and resolve(escaping.func) in ("jinja2.select_autoescape", "jinja2.utils.select_autoescape")):
                    yield issue("DC751", node, "medium", "Jinja2 autoescaping cannot be verified statically.", "Review the autoescape configuration.")  # B701 additional case
            if name == "ssl.SSLContext" and "protocol" in kw:
                protocol = arg("protocol", 0)
                if protocol is not None and resolve(protocol) in ("ssl.PROTOCOL_SSLv2", "ssl.PROTOCOL_SSLv3", "ssl.PROTOCOL_TLSv1_1"):
                    yield issue("DC752", node, "high", "Obsolete SSLContext protocol.", "Use modern TLS contexts.")  # B502-inspired
            # Additional native adaptations of Bandit 1.9.4 (Apache-2.0).
            # PyTorch check: Copyright (c) 2024 Stacklok, Inc.
            if name == "torch.serialization.load":
                weights = kw.get("weights_only")
                if not (isinstance(weights, ast.Constant) and weights.value is True) and None not in kw:
                    yield issue("DC754", node, "medium", "PyTorch load lacks explicit weights-only restriction.", "Use weights_only=True or safetensors.")  # B614
            if name in ("httpx.put", "httpx.patch", "httpx.delete", "httpx.head", "httpx.options", "httpx.stream", "requests.put", "requests.patch", "requests.delete", "requests.head", "requests.options"):
                timeout = kw.get("timeout")
                if isinstance(timeout, ast.Constant) and timeout.value is None:
                    yield issue("DC756", node, "medium", "HTTP timeout explicitly disabled.", "Configure bounded timeouts.")  # B113 additional APIs
            if name == "datasets.load_dataset":
                revision = kw.get("revision")
                dataset = arg("path", 0)
                local = string_literal(dataset) and dataset.value.startswith(("./", "../", "/"))
                pinned = string_literal(revision) and 7 <= len(revision.value) <= 40 and all(c in "0123456789abcdefABCDEF" for c in revision.value)
                if string_literal(dataset) and not local and not pinned and (revision is None or isinstance(revision, ast.Constant)) and None not in kw:
                    yield issue("DC757", node, "medium", "Dataset download lacks a pinned revision.", "Pin to a reviewed commit.")  # B615
            process_apis = {"subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}
            shell_apis = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
            command = arg("args", 0)
            shell = kw.get("shell")
            shell_enabled = name in shell_apis or name in process_apis and isinstance(shell, ast.Constant) and shell.value is True
            if shell_enabled and string_literal(command):
                import re
                if "*" in command.value and re.search(r"(?<![\w-])(?:chown|chmod|tar|rsync)\b", command.value):
                    yield issue("DC758", node, "high", "Shell wildcard may expand into command options.", "Avoid shell expansion of untrusted filenames.")  # B609
            if name in process_apis and isinstance(command, (ast.List, ast.Tuple)) and command.elts and string_literal(command.elts[0]):
                executable = command.elts[0].value
                if executable and not executable.startswith("/") and not (len(executable) > 2 and executable[1] == ":"):
                    yield issue("DC759", node, "low", "Process uses a nonabsolute executable path.", "Use a trusted executable path.")  # B607 subset
            if name in ("os.spawnlp", "os.spawnlpe"):
                executable = arg("file", 1 if name.startswith("os.spawn") else 0)
                if string_literal(executable) and not executable.value.startswith("/"):
                    yield issue("DC762", node, "low", "Executable lookup depends on PATH.", "Use a trusted absolute executable path.")  # B607 additional APIs
            # Additional variants of Bandit 1.9.4 checks (Apache-2.0).
            if name == "requests.api.request" and "timeout" not in kw and None not in kw:
                yield issue("DC765", node, "medium", "Generic HTTP request lacks timeout.", "Configure bounded timeouts.")  # B113 extension
            if name == "requests.api.request":
                timeout = kw.get("timeout")
                if isinstance(timeout, ast.Constant) and timeout.value is None:
                    yield issue("DC766", node, "medium", "Generic HTTP request disables timeout.", "Configure bounded timeouts.")  # B113 extension
            if name in ("huggingface_hub.repository_id", "huggingface_hub.file_download.hf_hub_download"):
                revision = kw.get("revision", kw.get("commit_id"))
                pinned = string_literal(revision) and 7 <= len(revision.value) <= 40 and all(c in "0123456789abcdefABCDEF" for c in revision.value)
                if not pinned and (revision is None or isinstance(revision, ast.Constant)) and None not in kw:
                    yield issue("DC767", node, "medium", "Hub operation lacks a pinned revision.", "Pin to a reviewed commit.")  # B615 subset
            if name in ("os.execl", "os.execle", "os.execv", "os.execve", "os.spawnl", "os.spawnle", "os.spawnv", "os.spawnve"):
                executable = arg("path", 1 if name.startswith("os.spawn") else 0)
                if string_literal(executable) and not executable.value.startswith("/") and not (len(executable.value) > 2 and executable.value[1] == ":"):
                    yield issue("DC768", node, "low", "Process replacement uses a relative path.", "Use a trusted absolute path.")  # B607
            if name in process_apis and string_literal(command) and command.value and not command.value.startswith("/") and not (len(command.value) > 2 and command.value[1] == ":"):
                yield issue("DC769", node, "low", "Process command uses a nonabsolute path.", "Use a trusted absolute executable path.")  # B607
            if shell_enabled and isinstance(command, (ast.List, ast.Tuple)) and all(string_literal(e) for e in command.elts):
                import re
                command_text = " ".join(e.value for e in command.elts)
                if "*" in command_text and re.search(r"(?<![\w-])(?:chown|chmod|tar|rsync)\b", command_text):
                    yield issue("DC770", node, "high", "Shell command arguments contain a risky wildcard.", "Avoid shell expansion of untrusted filenames.")  # B609
            if (not direct_sql_sink(node) or getattr(node.func, "attr", None) == "replace") and isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "replace") and string_literal(node.func.value):
                import re
                if re.search(r"\b(?:select\s+.*\bfrom|delete\s+from|insert\s+into|update\s+.*\bset)\b", node.func.value.value, re.I | re.S):
                    yield issue("DC771", node, "medium", "SQL constructed using string substitution.", "Use parameterized SQL.")  # B608
            # Additional native variants of Bandit security categories.
            if name == "yaml.unsafe_load_all":
                yield issue("DC776", node, "medium", "Unsafe YAML deserialization API.", "Use safe_load or safe_load_all.")  # B506 extension
            if name in ("cryptography.hazmat.decrepit.ciphers.algorithms.ARC4", "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES", "cryptography.hazmat.decrepit.ciphers.algorithms.Blowfish", "cryptography.hazmat.decrepit.ciphers.algorithms.CAST5", "cryptography.hazmat.decrepit.ciphers.algorithms.IDEA", "cryptography.hazmat.decrepit.ciphers.algorithms.SEED"):
                yield issue("DC777", node, "high", "Deprecated cipher implementation selected.", "Use modern authenticated encryption.")  # B304 extension
            if name == "numpy.lib.npyio.load":
                allow = kw.get("allow_pickle")
                if isinstance(allow, ast.Constant) and allow.value is True:
                    yield issue("DC778", node, "medium", "NumPy loading permits pickle deserialization.", "Disable pickle for untrusted arrays.")  # B301 extension
            if name == "joblib.numpy_pickle.load":
                yield issue("DC779", node, "medium", "Joblib deserialization requires trusted input.", "Load only authenticated trusted artifacts.")  # B301 extension
            if name == "ssl._SSLContext":
                protocol = arg("protocol", 0)
                if protocol is not None and resolve(protocol) == "ssl.PROTOCOL_TLSv1":
                    yield issue("DC780", node, "high", "SSLContext explicitly selects TLS 1.0.", "Use modern TLS.")  # B502 extension
            if name == "flask.app.Flask.run":
                debug = kw.get("debug")
                if isinstance(debug, ast.Constant) and debug.value is True:
                    yield issue("DC781", node, "high", "Flask debugger explicitly enabled.", "Disable debugging in deployed applications.")  # B201 subset
            if name == "lxml.etree.ETCompatXMLParser":
                entities = kw.get("resolve_entities")
                if isinstance(entities, ast.Constant) and entities.value is True:
                    yield issue("DC782", node, "medium", "XML parser explicitly resolves entities.", "Disable entity resolution for untrusted XML.")  # XML blacklist extension
            # Broad review is opt-in to preserve existing actionable-audit defaults.
            if bandit_review and name in process_apis and None not in kw and (shell is None or isinstance(shell, ast.Constant) and shell.value is False):
                yield issue("DC2844", node, "low", "Process started without a shell (broad review policy).", "Review executable and argument trust.")  # B603
            # Missing reference families. Keep process review separate from injection.
            if name in ("paramiko.exec_command", "paramiko.SSHClient.exec_command", "paramiko.client.SSHClient.exec_command"):
                yield issue("DC2839", node, "medium", "Remote SSH command requires shell input review.", "Avoid building remote commands from untrusted input.")  # B601
            if name and name not in process_apis and isinstance(shell, ast.Constant) and shell.value is True:
                yield issue("DC2840", node, "low", "Explicit shell option on a non-subprocess API requires review.", "Check the called API and avoid shell interpretation.")  # B604
            if name in ("os.execl", "os.execle", "os.execv", "os.execve", "os.spawnl", "os.spawnle", "os.spawnv", "os.spawnve"):
                executable = arg("path", 1 if name.startswith("os.spawn") else 0)
                if executable is not None and (bandit_review or not string_literal(executable)):
                    yield issue("DC2841", node, "low", "Dynamic process executable requires trust review.", "Use a reviewed executable and validated arguments.")  # B606 subset
            if name == "flask.Markup" and arg("s", 0) is not None and not string_literal(arg("s", 0)):
                yield issue("DC2842", node, "medium", "Dynamic value marked as HTML-safe.", "Escape untrusted content.")  # B704
            # Native extensions of Bandit security categories.
            if name in ("ssl.SSLContext", "ssl._SSLContext") and isinstance(arg("protocol", 0), ast.Constant) and type(arg("protocol", 0).value) is int and arg("protocol", 0).value in (0, 1, 3, 4):
                yield issue("DC784", node, "medium", "Numeric legacy TLS protocol requires review.", "Use named modern TLS constants.")
            if name in ("urllib3.PoolManager", "urllib3.ProxyManager"):
                certs = kw.get("cert_reqs")
                if certs is not None and resolve(certs) == "ssl.CERT_NONE":
                    yield issue("DC785", node, "high", "urllib3 certificate validation disabled.", "Require certificate validation.")
            if name == "ssl.wrap_socket":
                certs = kw.get("cert_reqs")
                if certs is not None and resolve(certs) == "ssl.CERT_NONE":
                    yield issue("DC787", node, "high", "TLS wrapper disables certificate validation.", "Use a verified SSLContext.")
            if name == "lxml.etree.ETCompatXMLParser":
                network = kw.get("no_network")
                if isinstance(network, ast.Constant) and network.value is False:
                    yield issue("DC788", node, "medium", "XML parser permits network access.", "Disable external network access.")
            if name == "lxml.etree.ETCompatXMLParser":
                huge = kw.get("huge_tree")
                if isinstance(huge, ast.Constant) and huge.value is True:
                    yield issue("DC789", node, "medium", "XML parser relaxes resource limits.", "Keep parser limits for untrusted XML.")
            if name in ("cloudpickle.load", "cloudpickle.loads"):
                yield issue("DC790", node, "medium", "Cloudpickle deserialization requires trusted input.", "Use authenticated trusted artifacts.")
            if name == "jsonpickle.unpickler.decode":
                safe = kw.get("safe")
                if isinstance(safe, ast.Constant) and safe.value is False:
                    yield issue("DC791", node, "high", "JSONpickle safe mode explicitly disabled.", "Avoid unsafe object reconstruction.")
            if name in ("Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new"):
                mode = arg("mode", 1)
                if mode is not None and resolve(mode) in ("Crypto.Cipher.AES.MODE_ECB", "Cryptodome.Cipher.AES.MODE_ECB"):
                    yield issue("DC792", node, "medium", "AES uses ECB mode.", "Use authenticated encryption.")
            if name == "werkzeug.run_simple":
                debugger = kw.get("use_debugger")
                if isinstance(debugger, ast.Constant) and debugger.value is True:
                    yield issue("DC793", node, "high", "Werkzeug interactive debugger enabled.", "Disable debugger in deployed services.")
            # Adapted from PyCQA/Bandit 1.9.4, B702 (Apache-2.0).
            # Modified to use DeadCode's qualified-name resolver and Finding model.
            if isinstance(name, str) and name.startswith("mako.") and name.endswith(".Template"):
                yield issue("DC708", node, "medium", "Mako template rendering requires explicit context-appropriate escaping.", "Review template variables and apply appropriate escaping for each output context.")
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

        # Additional explicit option review. Dotted constants are resolved without executing code.
        for rule, api, key, expected, severity, message in (
            ("DC2700", "ssl.SSLContext", "protocol", "ssl.PROTOCOL_TLSv1", "high", "Obsolete TLS protocol selected by keyword."),
            ("DC2701", "bcrypt.gensalt", "rounds", 4, "medium", "Minimum bcrypt work factor selected."),
            ("DC2702", "argon2.PasswordHasher", "time_cost", 1, "low", "Single Argon2 pass requires parameter review."),
            ("DC2703", "argon2.PasswordHasher", "memory_cost", 8, "medium", "Very low Argon2 memory cost."),
            ("DC2704", "asyncssh.connect", "known_hosts", None, "high", "SSH host-key verification disabled."),
            ("DC2705", "paramiko.Transport", "strict_kex", False, "medium", "Strict SSH key exchange disabled."),
            ("DC2706", "aiohttp.TCPConnector", "ssl", False, "high", "TLS certificate verification disabled."),
            ("DC2707", "aiohttp.ClientSession", "trust_env", True, "low", "HTTP client trusts environment proxy settings."),
            ("DC2708", "requests.Session.send", "verify", False, "high", "Prepared request TLS verification disabled."),
            ("DC2709", "urllib3.disable_warnings", "category", "urllib3.exceptions.InsecureRequestWarning", "low", "Insecure request warnings suppressed."),
            ("DC2710", "django.core.files.storage.FileSystemStorage", "file_permissions_mode", 511, "medium", "Uploaded files explicitly configured world-writable."),
            ("DC2711", "jinja2.Environment", "auto_reload", True, "low", "Template auto-reload explicitly enabled; review template directory trust."),
            ("DC2712", "os.open", "mode", 511, "medium", "File creation requests world-writable permissions."),
            ("DC2713", "os.mkdir", "mode", 511, "low", "Directory creation requests world-writable permissions; umask may restrict them."),
            ("DC2714", "torch.hub.load", "trust_repo", True, "medium", "Remote model repository explicitly trusted for code execution."),
            ("DC2715", "transformers.AutoModel.from_pretrained", "trust_remote_code", True, "medium", "Remote model code execution explicitly enabled."),
            ("DC2716", "transformers.AutoTokenizer.from_pretrained", "trust_remote_code", True, "medium", "Remote tokenizer code execution explicitly enabled."),
            ("DC2717", "flask.Flask.run", "use_debugger", True, "high", "Interactive Flask debugger explicitly enabled."),
            ("DC2718", "starlette.applications.Starlette", "debug", True, "medium", "Starlette debug responses enabled."),
            ("DC2719", "fastapi.FastAPI", "debug", True, "medium", "FastAPI debug responses enabled."),
        ):
            if name != api or key not in kw:
                continue
            value = kw[key]
            matches = resolve(value) == expected if isinstance(expected, str) and '.' in expected else isinstance(value, ast.Constant) and type(value.value) is type(expected) and value.value == expected
            if matches:
                yield issue(rule, node, severity, message, 'Review the explicit option and enforce the appropriate security policy.')

        # Library-specific literal configuration review.
        for rule, api, key, expected, severity, message in (
            ("DC2720", "ssl.SSLContext.wrap_socket", "do_handshake_on_connect", False, "low", "TLS handshake deferred; ensure it precedes application traffic."),
            ("DC2721", "ssl.create_default_context", "cafile", "", "low", "Empty CA file path requires configuration review."),
            ("DC2722", "aiohttp.ClientSession.get", "ssl", False, "high", "Request TLS verification disabled."),
            ("DC2723", "aiohttp.ClientSession.post", "ssl", False, "high", "Request TLS verification disabled."),
            ("DC2724", "aiohttp.ClientSession.request", "ssl", False, "high", "Request TLS verification disabled."),
            ("DC2725", "urllib3.HTTPSConnectionPool", "cert_reqs", "CERT_NONE", "high", "HTTPS pool certificate verification disabled."),
            ("DC2726", "urllib3.HTTPSConnectionPool", "assert_hostname", False, "high", "HTTPS pool hostname verification disabled."),
            ("DC2727", "urllib3.PoolManager", "assert_hostname", False, "high", "Pool hostname verification disabled."),
            ("DC2728", "httpx.HTTPTransport", "verify", False, "high", "HTTP transport certificate verification disabled."),
            ("DC2729", "httpx.AsyncHTTPTransport", "verify", False, "high", "Async HTTP transport certificate verification disabled."),
            ("DC2730", "httpx.Client", "trust_env", True, "low", "Environment proxy and CA configuration trusted."),
            ("DC2731", "httpx.AsyncClient", "trust_env", True, "low", "Async client trusts environment proxy and CA configuration."),
            ("DC2732", "paramiko.SSHClient.connect", "look_for_keys", True, "low", "Automatic local SSH key discovery requires credential review."),
            ("DC2733", "asyncssh.connect", "agent_forwarding", True, "medium", "SSH agent forwarding explicitly enabled."),
            ("DC2734", "asyncssh.connect", "server_host_key_algs", [], "low", "Empty SSH host-key algorithm list requires review."),
            ("DC2735", "docker.DockerClient", "tls", False, "medium", "Docker client TLS explicitly disabled; review endpoint transport."),
            ("DC2736", "docker.APIClient", "tls", False, "medium", "Docker API TLS explicitly disabled; review endpoint transport."),
            ("DC2737", "docker.tls.TLSConfig", "verify", False, "high", "Docker TLS certificate verification disabled."),
            ("DC2738", "redis.Redis", "ssl_cert_reqs", "none", "high", "Redis TLS certificate verification disabled."),
            ("DC2739", "redis.Redis", "ssl_check_hostname", False, "medium", "Redis TLS hostname verification disabled."),
            ("DC2740", "pymongo.MongoClient", "tlsAllowInvalidCertificates", True, "high", "MongoDB accepts invalid TLS certificates."),
            ("DC2741", "pymongo.MongoClient", "tlsAllowInvalidHostnames", True, "high", "MongoDB accepts invalid TLS hostnames."),
            ("DC2742", "pymongo.MongoClient", "tlsInsecure", True, "high", "MongoDB insecure TLS mode enabled."),
            ("DC2743", "psycopg.connect", "sslmode", "disable", "medium", "PostgreSQL TLS disabled."),
            ("DC2744", "psycopg2.connect", "sslmode", "allow", "low", "PostgreSQL permits unencrypted connections."),
            ("DC2745", "mysql.connector.connect", "ssl_disabled", True, "medium", "MySQL TLS explicitly disabled."),
            ("DC2746", "mysql.connector.connect", "ssl_verify_cert", False, "medium", "MySQL certificate verification disabled."),
            ("DC2747", "mysql.connector.connect", "ssl_verify_identity", False, "medium", "MySQL hostname verification disabled."),
            ("DC2748", "starlette.responses.Response.set_cookie", "httponly", False, "low", "Cookie accessible to scripts; review sensitivity."),
            ("DC2749", "starlette.responses.Response.set_cookie", "secure", False, "low", "Cookie lacks secure transport restriction."),
            ("DC2750", "starlette.middleware.sessions.SessionMiddleware", "https_only", False, "medium", "Session cookie HTTPS restriction disabled."),
            ("DC2751", "starlette.middleware.sessions.SessionMiddleware", "same_site", "none", "low", "Cross-site session cookie permitted; review CSRF controls."),
            ("DC2752", "starlette.middleware.trustedhost.TrustedHostMiddleware", "allowed_hosts", ["*"], "medium", "Trusted-host middleware accepts all hosts."),
            ("DC2753", "starlette.middleware.cors.CORSMiddleware", "allow_origins", ["*"], "low", "Wildcard CORS origins; review exposure."),
            ("DC2754", "flask_cors.CORS", "supports_credentials", True, "low", "Credentialed CORS requires restrictive origins."),
            ("DC2755", "werkzeug.wrappers.Response.set_cookie", "httponly", False, "low", "Cookie accessible to scripts; review sensitivity."),
            ("DC2756", "werkzeug.wrappers.Response.set_cookie", "secure", False, "low", "Cookie lacks secure transport restriction."),
            ("DC2757", "transformers.AutoConfig.from_pretrained", "trust_remote_code", True, "medium", "Remote configuration code explicitly trusted."),
            ("DC2758", "transformers.AutoModelForCausalLM.from_pretrained", "trust_remote_code", True, "medium", "Remote language model code explicitly trusted."),
            ("DC2759", "onnxruntime.SessionOptions", "enable_profiling", True, "low", "Profiling enabled; review sensitive model metadata and output location."),
        ):
            if name != api or key not in kw:
                continue
            value = kw[key]
            if isinstance(expected, list):
                matches = isinstance(value, (ast.List, ast.Tuple)) and len(value.elts) == len(expected) and all(isinstance(item, ast.Constant) and type(item.value) is type(want) and item.value == want for item, want in zip(value.elts, expected))
            else:
                matches = isinstance(value, ast.Constant) and type(value.value) is type(expected) and value.value == expected
            if matches:
                yield issue(rule, node, severity, message, 'Review deployment context and configure appropriate security controls.')

        # Infrastructure SDK options (qualified calls only).
        for rule, api, key, expected, severity, message in (
            ("DC2760", "docker.models.containers.ContainerCollection.run", "privileged", True, "high", "Container runs with elevated privileges."),
            ("DC2761", "docker.models.containers.ContainerCollection.run", "network_mode", "host", "medium", "Container shares host network namespace."),
            ("DC2762", "docker.models.containers.ContainerCollection.run", "pid_mode", "host", "medium", "Container shares host PID namespace."),
            ("DC2763", "docker.models.containers.ContainerCollection.run", "ipc_mode", "host", "medium", "Container shares host IPC namespace."),
            ("DC2764", "docker.models.containers.ContainerCollection.run", "user", "root", "medium", "Container explicitly runs as root."),
            ("DC2765", "docker.models.containers.ContainerCollection.run", "cap_add", ["ALL"], "high", "Container receives all Linux capabilities."),
            ("DC2766", "docker.models.containers.ContainerCollection.run", "security_opt", ["seccomp=unconfined"], "high", "Container seccomp restrictions disabled."),
            ("DC2767", "docker.models.containers.ContainerCollection.run", "security_opt", ["apparmor=unconfined"], "high", "Container AppArmor restrictions disabled."),
            ("DC2768", "kubernetes.client.V1SecurityContext", "privileged", True, "high", "Kubernetes container privileged mode enabled."),
            ("DC2769", "kubernetes.client.V1SecurityContext", "allow_privilege_escalation", True, "medium", "Container privilege escalation allowed."),
            ("DC2770", "kubernetes.client.V1SecurityContext", "run_as_user", 0, "medium", "Container explicitly runs as UID zero."),
            ("DC2771", "kubernetes.client.V1SecurityContext", "run_as_non_root", False, "low", "Non-root execution requirement disabled."),
            ("DC2772", "kubernetes.client.V1PodSpec", "host_network", True, "medium", "Pod shares host network."),
            ("DC2773", "kubernetes.client.V1PodSpec", "host_pid", True, "medium", "Pod shares host PID namespace."),
            ("DC2774", "kubernetes.client.V1PodSpec", "host_ipc", True, "medium", "Pod shares host IPC namespace."),
            ("DC2775", "kubernetes.client.V1PodSpec", "automount_service_account_token", True, "low", "Service account token explicitly mounted; review necessity."),
            ("DC2776", "kubernetes.client.V1Capabilities", "add", ["ALL"], "high", "All Linux capabilities requested."),
            ("DC2777", "kubernetes.client.V1SeccompProfile", "type", "Unconfined", "high", "Pod seccomp restrictions disabled."),
            ("DC2778", "kubernetes.client.V1HostPathVolumeSource", "path", "/", "high", "Host root filesystem exposed as a volume."),
            ("DC2779", "kubernetes.client.V1HostPathVolumeSource", "path", "/var/run/docker.sock", "high", "Docker daemon socket exposed as a volume."),
            ("DC2781", "botocore.config.Config", "signature_version", "unsigned", "medium", "Unsigned AWS requests explicitly configured."),
            ("DC2782", "boto3.client", "verify", False, "high", "AWS client certificate verification disabled."),
            ("DC2783", "boto3.resource", "verify", False, "high", "AWS resource certificate verification disabled."),
            ("DC2784", "pika.ConnectionParameters", "ssl_options", None, "low", "AMQP TLS options explicitly absent."),
            ("DC2785", "ldap3.Server", "use_ssl", False, "low", "LDAP TLS not enabled at connection creation; review StartTLS."),
            ("DC2786", "ldap3.Tls", "validate", 0, "high", "LDAP certificate verification disabled."),
            ("DC2787", "elasticsearch.Elasticsearch", "verify_certs", False, "high", "Elasticsearch certificate verification disabled."),
        ):
            if name != api or key not in kw:
                continue
            value = kw[key]
            if isinstance(expected, list):
                matches = isinstance(value, (ast.List, ast.Tuple)) and all(any(isinstance(item, ast.Constant) and type(item.value) is type(want) and item.value == want for item in value.elts) for want in expected)
            else:
                matches = isinstance(value, ast.Constant) and type(value.value) is type(expected) and value.value == expected
            if matches:
                yield issue(rule, node, severity, message, 'Apply least privilege and verify the deployment security configuration.')
    for node in source.nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Constant) and node.value.value is False:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if resolve(target) == 'kubernetes.client.Configuration.verify_ssl':
                    yield issue('DC2780', node, 'high', 'Kubernetes API TLS verification disabled.', 'Enable TLS certificate verification.')
