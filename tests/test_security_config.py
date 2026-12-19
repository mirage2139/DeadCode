import ast
import unittest
from types import SimpleNamespace
from deadcode_suite.checks.security_config import analyze

class SecurityConfigTests(unittest.TestCase):
    def scan(self, code):
        def resolve(node):
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return resolve(node.value) + "." + node.attr
            return ""
        source = SimpleNamespace(nodes=list(ast.walk(ast.parse(code))), path="sample.py")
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
