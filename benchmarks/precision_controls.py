"""First-party, hand-labeled negative controls for nominal return inference.

The nine pinned external outcomes are a separate population. These tiny
modules model traps a nominal-shape improvement must not introduce; targets
are parsed, never imported. None is an open-world oracle, NOT "NoneType".
"""
import ast

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


# Each module has exactly one probe target named check. None means a caller or
# arbitrary external function may supply any result type, so abstain. Closed
# lists name *all* feasible normal return types, not just one possible result.
CASES = {
    'known_literal': ("def check():\n    return 'ready'\n", ['str']),
    'shadowed_local_constructor': ("def check(tuple, xs):\n    return tuple(xs)\n", None),
    'shadowed_module_constructor': (
        "from provider import factory as list\ndef check(xs):\n    return list(xs)\n", None),
    'shadowed_global_late_binding': (
        "def check(xs):\n    return tuple(xs)\nfrom provider import constructor as tuple\n", None),
    'unknown_receiver_join': ("def check(item, xs):\n    return item.join(xs)\n", None),
    'overloaded_radd': ("def check(suffix):\n    return 'prefix' + suffix\n", None),
    'annotated_open_result': ("def check(make) -> str:\n    return make()\n", None),
    'mixed_return': ("def check(flag):\n    if flag:\n        return []\n    return ()\n",
                     ['list', 'tuple']),
    'implicit_fallthrough': ("def check(flag):\n    if flag:\n        return []\n",
                             ['NoneType', 'list']),
    'loop_rebinding': ("def check(xs):\n    out = []\n    for value in xs:\n"
                       "        out = value\n    return out\n", None),
    'nested_generator': ("def check():\n    def inner():\n        yield 1\n    return 17\n", ['int']),
    'generator_expression': ("def check():\n    parts = (n for n in [])\n    return 17\n", ['int']),
    'decorator_replaces_callable': ("from provider import replace\n@replace\n"
                                    "def check():\n    yield 1\n", None),
}


# Prevent all-unknown implementations from passing controls. The base engine
# already resolves these four positive controls without limits.
REQUIRED_EXACT = {'known_literal', 'mixed_return', 'implicit_fallthrough', 'generator_expression'}


def outcome(expected, observed, listed):
    if not listed:
        return 'unlisted'
    if observed is None:
        return 'abstained'
    if expected is None:
        return 'unsupported_claim'
    return 'exact' if observed == expected else 'mismatch'


def measure():
    rows = []
    counts = dict.fromkeys(('exact', 'abstained', 'unlisted', 'unsupported_claim', 'mismatch'), 0)
    for name, (source, expected) in CASES.items():
        path = 'control.py'
        report = ObjectAnalysis([Source(path, ast.parse(source, filename=path), source)]).report()
        result = {f['function']: f['return_types'] for f in report['functions']}
        observed, listed = result.get('control:check'), 'control:check' in result
        score = outcome(expected, observed, listed)
        counts[score] += 1
        rows.append({'case': name, 'expected_types': expected, 'observed': observed,
                     'listed': listed, 'outcome': score, 'native_limits': report['limit_reasons']})
    return {'total': len(rows), 'counts': counts, 'rows': rows}
