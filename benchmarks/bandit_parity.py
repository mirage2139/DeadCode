"""Run pinned Bandit and native DeadCode against the same labeled static fixtures.

Scores presence per rule family/file, not exploitability or full rule parity.
Other findings are counted but not scored. Target files are never imported.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from collections import defaultdict
from importlib.metadata import version
from deadcode_suite import Analyzer, Config

HERE = Path(__file__).resolve().parent


def evaluate():
    cases = json.loads((HERE / 'bandit_cases.json').read_text(encoding='utf-8'))
    reference = json.loads((HERE / 'bandit_reference.json').read_text(encoding='utf-8'))
    if version('bandit') != reference['bandit_version']:
        raise ValueError('Bandit version differs from reference')
    ids = [row['bandit'] for row in cases]
    if sorted(ids) != sorted(r['id'] for r in reference['rules']):
        raise ValueError('Missing or duplicate reference IDs in case inventory')
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for case in cases:
            for polarity in ('positive', 'negative'):
                (root / f"{case['bandit']}_{polarity}.py").write_text(case[polarity] + '\n', encoding='utf-8')
        native = Analyzer(root, checks=('security',), config=Config(bandit_review=True)).run()
        if not native.complete:
            raise RuntimeError(f'Native scan incomplete: {native.errors}')
        cmd = [sys.executable, '-m', 'bandit', '-q', '-r', str(root), '-f', 'json', '--exit-zero']
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=90, cwd=root)
        if p.returncode != 0:
            raise RuntimeError(f'Bandit exit {p.returncode}: {p.stderr}')
        upstream = json.loads(p.stdout)
        if upstream['errors']:
            raise RuntimeError(f"Bandit scan incomplete: {upstream['errors']}")
        actual = defaultdict(set)
        bandit = defaultdict(set)
        for finding in native.findings:
            actual[Path(finding.path).name].add(finding.rule)
        for finding in upstream['results']:
            bandit[Path(finding['filename']).name].add(finding['test_id'])
        rows = []
        for case in cases:
            b = case['bandit']
            positive, negative = f'{b}_positive.py', f'{b}_negative.py'
            mapped = set(case['deadcode'])
            rows.append({'bandit': b, 'scope': 'candidate' if mapped else 'policy-excluded',
                         'reference_positive': b in bandit[positive], 'reference_negative': b not in bandit[negative],
                         'native_positive': bool(mapped & actual[positive]), 'native_negative': not bool(mapped & actual[negative]),
                         'native_positive_rules': sorted(mapped & actual[positive]), 'native_negative_rules': sorted(mapped & actual[negative]),
                         'other_native_findings': sorted((actual[positive] | actual[negative]) - mapped)})
    scored = [r for r in rows if r['scope'] == 'candidate' and r['reference_positive'] and r['reference_negative']]
    tp = sum(r['native_positive'] for r in scored)
    fp = sum(not r['native_negative'] for r in scored)
    fn = len(scored) - tp
    return {'bandit_version': reference['bandit_version'], 'bandit_review': True, 'reference_ids': len(rows),
            'policy_excluded': sum(r['scope'] == 'policy-excluded' for r in rows), 'scored': len(scored),
            'reference_fixture_invalid': [r['bandit'] for r in rows if not r['reference_positive'] or not r['reference_negative']],
            'tp': tp, 'fp': fp, 'fn': fn, 'precision': tp/(tp+fp) if tp+fp else None,
            'recall': tp/(tp+fn) if tp+fn else None, 'rows': rows}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--strict', action='store_true')
    args = ap.parse_args()
    result = evaluate()
    print(json.dumps(result, indent=2))
    return int(args.strict and (bool(result['reference_fixture_invalid']) or result['precision'] is None or result['recall'] is None or result['precision'] < .95 or result['recall'] < .95))


if __name__ == '__main__':
    raise SystemExit(main())
