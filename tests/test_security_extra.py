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
