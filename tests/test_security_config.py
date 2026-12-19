import ast
import unittest
from types import SimpleNamespace
from deadcode_suite.checks.security_config import analyze

class SecurityConfigTests(unittest.TestCase):
    def scan(self, code, path='sample.py'):
        def resolve(node):
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return resolve(node.value) + "." + node.attr
            return ""
        tree = ast.parse(code)
        source = SimpleNamespace(nodes=list(ast.walk(tree)), tree=tree, path=path)
        return [f.rule for f in analyze(source, resolve)]

    def test_signals(self):
        for code, expected in [
            ("import telnetlib", "DC249"),
            ("import pickle", "DC250"),
            ("from xmlrpc.server import SimpleXMLRPCServer", "DC251"),
            ("assert authorized", "DC252"),
            ("werkzeug.serving.run_simple(host, port, app, use_debugger=True)", "DC253"),
            ("requests.get(url, timeout=None)", "DC255"),
            ("logging.basicConfig(level='DEBUG')", "DC257"),
            ("http.cookiejar.Cookie(secure=False)", "DC258"),
            ("@django.views.decorators.csrf.csrf_exempt\ndef view(): pass", "DC259"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])

    def test_safe(self):
        for code in ["import json", "requests.get(url, timeout=5)", "logging.basicConfig(level='INFO')", "http.cookiejar.Cookie(secure=True)", "werkzeug.serving.run_simple(host, port, app, use_debugger=False)"]:
            self.assertEqual(self.scan(code), [])

    def test_django_settings(self):
        for code, expected in [
            ("DEBUG = True", "DC260"),
            ("SESSION_COOKIE_SECURE = False", "DC261"),
            ("CSRF_COOKIE_SECURE = False", "DC262"),
            ("SESSION_COOKIE_HTTPONLY = False", "DC263"),
            ("SECURE_SSL_REDIRECT = False", "DC264"),
            ("SECURE_HSTS_SECONDS = 0", "DC265"),
            ("ALLOWED_HOSTS = ['*']", "DC266"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code, "app/settings.py"), [expected])
                self.assertEqual(self.scan(code), [])
        self.assertEqual(self.scan("DEBUG = False\nALLOWED_HOSTS = ['example.org']", "settings.py"), [])

    def test_crypto_config(self):
        self.assertEqual(self.scan("urllib.request.urlopen(url, context=ssl._create_unverified_context())"), ["DC267"])
        self.assertEqual(self.scan("jwt.encode(data, key, algorithm='none')"), ["DC268"])
        self.assertEqual(self.scan("hashlib.scrypt(data, n=512)"), ["DC269"])
        self.assertEqual(self.scan("hashlib.scrypt(data, n=32768)"), [])

    def test_explicit_security_options(self):
        for code, expected in [
            ("numpy.load(allow_pickle=True)", "DC270"),
            ("httpx.Client(verify=False)", "DC271"),
            ("httpx.Client(timeout=None)", "DC272"),
            ("lxml.etree.XMLParser(huge_tree=True)", "DC273"),
            ("lxml.etree.XMLParser(no_network=False)", "DC274"),
            ("werkzeug.serving.run_simple(use_reloader=True)", "DC275"),
            ("urllib3.PoolManager(cert_reqs=\"CERT_NONE\")", "DC276"),
            ("requests.Session.request(verify=False)", "DC277"),
            ("tarfile.TarFile.extractall(filter=\"fully_trusted\")", "DC278"),
            ("flask.Flask.run(debug=True)", "DC279"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['numpy.load(path, allow_pickle=False)', 'httpx.Client(verify=True)', 'httpx.Client(timeout=10)', 'lxml.etree.XMLParser(huge_tree=False)', 'tarfile.TarFile.extractall(archive, filter="data")']:
            self.assertEqual(self.scan(code), [])

    def test_more_explicit_options(self):
        for code, expected in [
            ("ssl.SSLContext(protocol=ssl.PROTOCOL_TLSv1)", "DC2700"),
            ("bcrypt.gensalt(rounds=4)", "DC2701"),
            ("argon2.PasswordHasher(time_cost=1)", "DC2702"),
            ("argon2.PasswordHasher(memory_cost=8)", "DC2703"),
            ("asyncssh.connect(known_hosts=None)", "DC2704"),
            ("paramiko.Transport(strict_kex=False)", "DC2705"),
            ("aiohttp.TCPConnector(ssl=False)", "DC2706"),
            ("aiohttp.ClientSession(trust_env=True)", "DC2707"),
            ("requests.Session.send(verify=False)", "DC2708"),
            ("urllib3.disable_warnings(category=urllib3.exceptions.InsecureRequestWarning)", "DC2709"),
            ("django.core.files.storage.FileSystemStorage(file_permissions_mode=511)", "DC2710"),
            ("jinja2.Environment(auto_reload=True)", "DC2711"),
            ("os.open(mode=511)", "DC2712"),
            ("os.mkdir(mode=511)", "DC2713"),
            ("torch.hub.load(trust_repo=True)", "DC2714"),
            ("transformers.AutoModel.from_pretrained(trust_remote_code=True)", "DC2715"),
            ("transformers.AutoTokenizer.from_pretrained(trust_remote_code=True)", "DC2716"),
            ("flask.Flask.run(use_debugger=True)", "DC2717"),
            ("starlette.applications.Starlette(debug=True)", "DC2718"),
            ("fastapi.FastAPI(debug=True)", "DC2719"),
        ]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [expected])
        for code in ['asyncssh.connect(host, known_hosts=path)', 'aiohttp.TCPConnector(ssl=True)', 'torch.hub.load(repo, trust_repo=False)', 'fastapi.FastAPI(debug=False)', 'bcrypt.gensalt(rounds=12)']:
            self.assertEqual(self.scan(code), [])
