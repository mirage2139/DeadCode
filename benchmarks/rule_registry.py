"""Generate and validate the native security rule registry against source owners."""
import argparse
import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
OWNERS = ('security', 'security_extra', 'security_config', 'secrets', 'infrastructure',
          'infrastructure_yaml', 'supply_chain', 'advisories')


def registry():
    rules = {}
    for module in OWNERS:
        path = ROOT / 'src/deadcode_suite/checks' / (module + '.py')
        tree = ast.parse(path.read_text(encoding='utf-8'))
        ids = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r'DC\d+', n.value)}
        for rule in sorted(ids):
            if rule in rules:
                raise ValueError(f'ID collision: {rule} in {module} and {rules[rule]["owner"]}')
            rules[rule] = {'owner': path.relative_to(ROOT).as_posix(), 'bandit': [], 'broad_review_only': rule in ('DC2843','DC2844')}
    for case in json.loads((HERE / 'bandit_cases.json').read_text(encoding='utf-8')):
        for rule in case['deadcode']:
            if rule not in rules:
                raise ValueError(f'Mapped rule not found: {rule}')
            rules[rule]['bandit'].append(case['bandit'])
    return {'scope': 'native syntactic security, infrastructure, supply chain and secret rules; excludes semantic taint and non-security checks',
            'rules': dict(sorted(rules.items(), key=lambda row: int(row[0][2:])))}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    path = HERE / 'security_rule_registry.json'
    expected = json.dumps(registry(), indent=2) + '\n'
    if args.check:
        if path.read_text(encoding='utf-8') != expected:
            raise SystemExit('Rule registry stale; regenerate with benchmarks/rule_registry.py')
    else:
        path.write_text(expected, encoding='utf-8')
    print(len(registry()['rules']), 'unique native IDs')


if __name__ == '__main__':
    main()
