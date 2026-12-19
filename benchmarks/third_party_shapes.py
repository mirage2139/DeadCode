"""Compare top-level return shapes in two unchanged, digest-pinned modules offline."""
import argparse
import ast
import hashlib
import json
from importlib.metadata import version
from itertools import islice
from pathlib import Path


REFERENCE = Path(__file__).with_name('third_party_shapes.json')
FIXTURES = Path(__file__).with_name('external_shapes')
PIN = '4.4.1'
BYTE_CAP = 16_384
INFERENCE_CAP = 32
# Hand-labeled before measuring. All top-level functions are included; annotations,
# docstring examples and return/yield syntax are the oracle, not agreement between tools.
SAMPLES = {
    'formatting.py': (
        'https://github.com/pallets/click/blob/934813e4d421071a1b3db3973c02fe2721359a6e/src/click/formatting.py',
        '16b7f4fb95b7dfe968c98fe2f6aaf05d1f3e4939d6de6e60bf2c4b554772c729',
        {'measure_table': 'tuple', 'iter_rows': 'generator', 'wrap_text': 'str', 'join_options': 'tuple'},
    ),
    'formatutils.py': (
        'https://github.com/mahmoud/boltons/blob/5aed99eb066f563fbad2231498492df8403a643d/boltons/formatutils.py',
        '15c7963d5c97b11ec7a419e9e4aec7c20ca765bcf701306510c9c57c7eaeb1a4',
        {'construct_format_field_str': 'str', 'split_format_str': 'list', 'infer_positional_format_args': 'str',
         'get_format_args': 'tuple', 'tokenize_format_str': 'list'},
    ),
}


def verified_source(path, digest):
    if not path.is_file():
        raise ValueError(f'not a regular input file: {path.name}')
    with path.open('rb') as stream:
        raw = stream.read(BYTE_CAP + 1)
    if len(raw) > BYTE_CAP or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f'expected unchanged pinned source: {path.name}')
    return raw.decode('utf-8')


def reference_types(function):
    import astroid
    from astroid import bases
    from astroid_parity import normalize

    try:
        values = list(islice(function.infer_call_result(None), INFERENCE_CAP + 1))
    except astroid.InferenceError:
        return None
    if not values or len(values) > INFERENCE_CAP:
        return None
    labels = ['generator' if isinstance(v, bases.Generator) else normalize(v) for v in values]
    # Astroid sometimes reports a built-in instance by qname and sometimes
    # as a literal node. Both denote the same coarse built-in return type.
    return None if None in labels else sorted({s.removeprefix('builtins.') for s in labels})


def count_shapes(rows, analyzer):
    return {
        'exact': sum(r[analyzer] == [r['expected']] for r in rows),
        'unknown': sum(r[analyzer] is None for r in rows),
        'disagreement': sum(r[analyzer] is not None and r[analyzer] != [r['expected']] for r in rows),
    }


def compare(directory):
    # Authenticate ALL input bytes before handing any to an analyzer.
    inputs = {name: verified_source(directory / (name + '.txt'), digest) for name, (_, digest, _) in SAMPLES.items()}
    if version('astroid') != PIN:
        raise ValueError(f'Astroid {PIN} required')
    import astroid
    from deadcode_suite.discovery import Source
    from deadcode_suite.object_analysis import ObjectAnalysis

    from precision_controls import measure

    reports = []
    for name, (url, digest, oracle) in SAMPLES.items():
        code = inputs[name]
        tree = ast.parse(code, filename=name)
        definitions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if set(definitions) != set(oracle):
            raise ValueError(f'{name}: oracle must cover every top-level function')
        # Analyze as isolated modules, not as installed click or boltons packages.
        scope = 'ft_external_' + Path(name).stem
        native = ObjectAnalysis([Source(scope + '.py', tree, code)]).report()
        found = {r['function']: r['return_types'] for r in native['functions']}
        ref = astroid.parse(code, module_name=scope)
        rows = []
        for func, expected in oracle.items():
            key = f'{scope}:{func}'
            node = definitions[func]
            rows.append({'function': func, 'lines': [node.lineno, node.end_lineno], 'expected': expected,
                         'native': found.get(key), 'native_listed': key in found,
                         'astroid': reference_types(ref.locals[func][0])})
        reports.append({'file': name, 'source': url, 'sha256': digest, 'rows': rows,
                        'native_limits': native['limit_reasons']})
    all_rows = [r for s in reports for r in s['rows']]
    return {'schema': 2, 'astroid_version': PIN, 'total': len(all_rows),
            'native': count_shapes(all_rows, 'native'), 'astroid': count_shapes(all_rows, 'astroid'),
            'samples': reports, 'synthetic_controls': measure()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, nargs='?', default=FIXTURES,
                        help='directory with pinned *.py.txt files (default: bundled originals)')
    parser.add_argument('--strict', action='store_true', help='fail on any difference from the committed report')
    parser.add_argument('--require-all-native', action='store_true',
                        help='require all external shapes exact and no spurious assertions in controls')
    args = parser.parse_args(argv)
    try:
        actual = compare(args.directory)
    except (OSError, ValueError, ImportError) as error:
        parser.exit(2, f'{error}\n')
    print(json.dumps(actual, indent=2))
    return int((args.strict and actual != json.loads(REFERENCE.read_text(encoding='utf-8')))
               or (args.require_all_native and not native_gate(actual)))


def native_gate(report):
    from precision_controls import REQUIRED_EXACT

    controls = report['synthetic_controls']
    exact = {r['case'] for r in controls['rows'] if r['outcome'] == 'exact'}
    return (report['native']['exact'] == report['total']
            and not any(s['native_limits'] for s in report['samples'])
            and REQUIRED_EXACT <= exact
            and not (controls['counts']['mismatch'] or controls['counts']['unsupported_claim'])
            and not any(r['native_limits'] for r in controls['rows']))


if __name__ == '__main__':
    raise SystemExit(main())
