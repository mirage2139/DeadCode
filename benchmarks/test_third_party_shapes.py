"""Offline regression and evidence-boundary tests for the pinned shape slice."""
import json
from pathlib import Path
import tempfile
import unittest
from importlib.metadata import PackageNotFoundError, version
from unittest.mock import patch

import third_party_shapes as gate


class ThirdPartyShapes(unittest.TestCase):
    def test_pins_cover_all_reported_functions_once(self):
        import ast

        expected = json.loads(gate.REFERENCE.read_text(encoding='utf-8'))
        self.assertEqual(len(expected['samples']), len(gate.SAMPLES))
        self.assertEqual({s['file'] for s in expected['samples']}, set(gate.SAMPLES))
        for sample in expected['samples']:
            name = sample['file']
            source, digest, oracle = gate.SAMPLES[name]
            self.assertEqual((sample['source'], sample['sha256']), (source, digest))
            tree = ast.parse(gate.verified_source(gate.FIXTURES / (name + '.txt'), digest))
            defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            rows = {r['function']: r for r in sample['rows']}
            self.assertEqual({n.name for n in defs}, set(oracle))
            self.assertEqual(set(rows), set(oracle))
            self.assertEqual(len(sample['rows']), len(defs))
            for n in defs:
                self.assertEqual((rows[n.name]['expected'], rows[n.name]['lines']),
                                 (oracle[n.name], [n.lineno, n.end_lineno]))
        all_rows = [r for s in expected['samples'] for r in s['rows']]
        self.assertEqual(expected['total'], len(all_rows))
        for analyzer in ('native', 'astroid'):
            self.assertEqual(expected[analyzer], gate.count_shapes(all_rows, analyzer))
            self.assertEqual(sum(expected[analyzer].values()), len(all_rows))

    def test_missing_modified_and_oversized_input_rejected_before_parser(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch('ast.parse', side_effect=AssertionError('unverified bytes reached a parser')):
                with self.assertRaisesRegex(ValueError, 'regular'):
                    gate.compare(root)
                for name in gate.SAMPLES:
                    (root / (name + '.txt')).write_bytes((gate.FIXTURES / (name + '.txt')).read_bytes())
                file = root / 'formatutils.py.txt'
                for raw in (file.read_bytes() + b'\n', b'x' * (gate.BYTE_CAP + 1)):
                    file.write_bytes(raw)
                    with self.assertRaisesRegex(ValueError, 'unchanged'):
                        gate.compare(root)

    def test_unknown_not_scored_as_exact_or_as_disagreement(self):
        self.assertEqual(gate.count_shapes([{'expected': 'list', 'x': x}
                                           for x in (None, ['list'], ['list', 'tuple'])], 'x'),
                         {'exact': 1, 'unknown': 1, 'disagreement': 1})

    def test_exact_pinned_external_measurements(self):
        try:
            installed = version('astroid')
        except PackageNotFoundError:
            installed = None
        if installed != gate.PIN:
            self.skipTest(f'optional reference requires astroid=={gate.PIN}')
        self.assertEqual(gate.compare(gate.FIXTURES), json.loads(gate.REFERENCE.read_text(encoding='utf-8')))


if __name__ == '__main__':
    unittest.main()
