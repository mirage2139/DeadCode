"""Location-specific dead-code controls: a clean rule count alone is not evidence."""
from pathlib import Path
import tempfile
import textwrap
import unittest

from deadcode_suite import Analyzer


class DeadCodePrecision(unittest.TestCase):
    def assert_probe_locations(self, source, dead, live):
        """Check exact DC102/DC109 lines and that explicitly reachable probes stay clean."""
        code = textwrap.dedent(source).lstrip()
        numbered = {line.split('# probe:')[1].strip(): n
                    for n, line in enumerate(code.splitlines(), start=1) if '# probe:' in line}
        self.assertEqual(set(dead) | set(live), set(numbered))
        with tempfile.TemporaryDirectory() as root:
            Path(root, 'sample.py').write_text(code, encoding='utf-8')
            report = Analyzer(root, checks=['code']).run()
        self.assertTrue(report.complete, report.errors)
        actual = {(f.path, f.line) for f in report.findings if f.rule in {'DC102', 'DC109'}}
        self.assertEqual(actual, {('sample.py', numbered[name]) for name in dead})
        for name in live:
            self.assertNotIn(('sample.py', numbered[name]), actual)

    def test_return_in_conditional_does_not_kill_fallthrough_or_finally(self):
        self.assert_probe_locations('''
            def normalize(value):
                try:
                    if value:
                        return str(value)    # probe: positive path
                        value = 2            # probe: after return
                finally:
                    print("leaving")         # probe: always cleanup
                return "missing"             # probe: fallthrough
        ''', {'after return'}, {'positive path', 'always cleanup', 'fallthrough'})

    def test_break_and_continue_do_not_remove_exhaustion_or_nested_exit(self):
        self.assert_probe_locations('''
            def find(rows):
                for row in rows:
                    if row is None:
                        continue
                        print("ignored")     # probe: after continue
                    if row:
                        break
                        print("unused")      # probe: after break
                else:
                    return "exhausted"       # probe: exhaustion
                return "found"               # probe: break target
        ''', {'after continue', 'after break'}, {'exhaustion', 'break target'})

    def test_nested_function_exit_does_not_terminate_its_enclosing_function(self):
        self.assert_probe_locations('''
            def outer(flag):
                def inner():
                    return 1
                    return 2                 # probe: inner dead
                if flag:
                    return inner()           # probe: inner call
                return 3                     # probe: outer exit
        ''', {'inner dead'}, {'inner call', 'outer exit'})
