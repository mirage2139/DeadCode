"""Native regression matrix; Bandit is an optional benchmark-only dependency."""
import ast
import json
from pathlib import Path
import re
import tempfile
import unittest
from deadcode_suite import Analyzer, Config
from deadcode_suite.checks import security, security_extra, security_config, infrastructure, infrastructure_yaml

ROOT = Path(__file__).resolve().parents[1]


class BanditParityTests(unittest.TestCase):
    def scan(self, code, *, broad=False):
        with tempfile.TemporaryDirectory() as work:
            Path(work, 'sample.py').write_text(code, encoding='utf-8')
            result = Analyzer(work, checks=('security',), config=Config(bandit_review=broad)).run()
            self.assertTrue(result.complete, result.errors)
            return list(result.findings)

    def test_native_reference_matrix(self):
        cases = json.loads((ROOT / 'benchmarks/bandit_cases.json').read_text(encoding='utf-8'))
        inventory = json.loads((ROOT / 'benchmarks/bandit_reference.json').read_text(encoding='utf-8'))
        self.assertEqual(sorted(c['bandit'] for c in cases), sorted(r['id'] for r in inventory['rules']))
        for case in cases:
            mapped = set(case['deadcode'])
            if mapped:
                with self.subTest(reference=case['bandit']):
                    self.assertTrue(mapped & {f.rule for f in self.scan(case['positive'], broad=True)})
                    self.assertFalse(mapped & {f.rule for f in self.scan(case['negative'], broad=True)})

    def test_no_cross_detector_id_collision(self):
        owners = {}
        for module in (security, security_extra, security_config, infrastructure, infrastructure_yaml):
            tree = ast.parse(Path(module.__file__).read_text(encoding='utf-8'))
            ids = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r'DC\d+', n.value)}
            for rule in ids:
                self.assertNotIn(rule, owners, (rule, module.__name__, owners.get(rule)))
                owners[rule] = module.__name__

    def test_alias_scope_and_instance(self):
        findings = self.scan('import requests as r\ndef first(r):\n    r.get(url, verify=False)\ndef second():\n    import requests as local\n    local.get(url, verify=False, timeout=1)\n')
        self.assertEqual([(f.rule, f.line) for f in findings], [('DC206', 6)])
        findings = self.scan('from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n')
        self.assertEqual([f.rule for f in findings], ['DC279'])
        self.assertEqual(self.scan('def eval(value): return value\neval(data)\n'), [])

    def test_duplicates_and_independent_findings(self):
        findings = self.scan('import httpx\nhttpx.Client(verify=False, timeout=None)\n')
        self.assertEqual({f.rule for f in findings}, {'DC271', 'DC272'})
        self.assertEqual(len(findings), 2)
        findings = self.scan('import paramiko\nc = paramiko.SSHClient()\nc.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n')
        self.assertEqual([f.rule for f in findings], ['DC746'])
        findings = self.scan('import jsonpickle\njsonpickle.decode(data, safe=False)\n')
        self.assertEqual([f.rule for f in findings], ['DC238'])
        self.assertEqual(findings[0].severity, 'high')

    def test_broad_review_policy(self):
        code = 'import subprocess\nsubprocess.run(["/usr/bin/echo", value])'
        self.assertEqual(self.scan(code), [])
        self.assertEqual({f.rule for f in self.scan(code, broad=True)}, {'DC2843', 'DC2844'})
        with self.assertRaises(ValueError):
            Config(bandit_review='true')

    def test_safe_markup_and_tar_factory(self):
        self.assertEqual(self.scan('from markupsafe import Markup\nMarkup("trusted literal")'), [])
        unsafe = self.scan('import tarfile\narchive = tarfile.open(path)\narchive.extractall()')
        self.assertEqual([f.rule for f in unsafe], ['DC248'])
        self.assertEqual(self.scan('import tarfile\narchive = tarfile.open(path)\narchive.extractall(filter="data")'), [])

    def test_numeric_tls_and_literal_bidi(self):
        self.assertFalse(self.scan('import ssl\nssl.SSLContext(5)'))
        self.assertFalse(self.scan('import ssl\nssl.SSLContext(True)'))
        self.assertEqual([f.rule for f in self.scan('import ssl\nssl.SSLContext(3)')], ['DC784'])
        self.assertEqual([f.rule for f in self.scan('# ' + chr(0x202e))], ['DC773'])
        self.assertFalse(self.scan('value = "\\u202e"'))
