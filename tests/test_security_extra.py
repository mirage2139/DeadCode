import ast
import unittest
from types import SimpleNamespace
from deadcode_suite.checks.security_extra import analyze

class SecurityExtraTests(unittest.TestCase):
    def scan(self, code):
        tree = ast.parse(code)
        def resolve(node):
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return resolve(node.value) + "." + node.attr
            return ""
        return [f.rule for f in analyze(SimpleNamespace(nodes=list(ast.walk(tree)), path="fixture.py"), resolve)]

    def test_unsafe_yaml(self):
        self.assertEqual(self.scan("yaml.load(data, Loader=yaml.UnsafeLoader)"), ["DC214"])

    def test_safe_yaml(self):
        self.assertEqual(self.scan("yaml.load(data, Loader=yaml.SafeLoader)"), [])

    def test_temporary_file(self):
        self.assertEqual(self.scan("tempfile.mktemp()"), ["DC215"])
        self.assertEqual(self.scan("tempfile.mkstemp()"), [])

    def test_pbkdf2(self):
        self.assertEqual(self.scan("hashlib.pbkdf2_hmac('sha256', p, s, 1000)"), ["DC218"])
        self.assertEqual(self.scan("hashlib.pbkdf2_hmac('sha256', p, s, 600000)"), [])

    def test_api_signals(self):
        for code, rule in [
            ("os.system(command)", "DC219"),
            ("ftplib.FTP(host)", "DC220"),
            ("ssl.wrap_socket(sock)", "DC221"),
            ("Crypto.Cipher.DES.new(key)", "DC222"),
            ("cryptography.hazmat.primitives.ciphers.modes.ECB()", "DC223"),
            ("xml.etree.ElementTree.fromstring(data)", "DC224"),
            ("requests.get(url)", "DC225"),
            ("ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "DC226"),
            ("os.chmod(path, 0o777)", "DC227"),
            ("jinja2.Environment(autoescape=False)", "DC228"),
        ]:
            with self.subTest(rule=rule):
                self.assertEqual(self.scan(code), [rule])

    def test_negative_controls(self):
        for code in ["requests.get(url, timeout=5)", "requests.get(url, **options)",
                     "os.chmod(path, 0o600)", "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
                     "jinja2.Environment(autoescape=True)", "subprocess.run(args, shell=False)"]:
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [])
