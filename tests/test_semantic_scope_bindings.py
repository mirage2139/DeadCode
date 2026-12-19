"""Conservative scalar call resolution under Python lexical rebinding."""
import ast
import textwrap
import unittest

from deadcode_suite.discovery import Source
from deadcode_suite.semantic import Semantic


def infer(code, function="probe"):
    code = textwrap.dedent(code)
    module = Source("sample.py", ast.parse(code), code)
    rows = Semantic([module]).report()["functions"]
    return {row["function"]: row["return_types"] for row in rows}.get("sample:" + function)


class SemanticScopeBindingTests(unittest.TestCase):
    def test_sibling_global_write_invalidates_builtin_binding(self):
        self.assertIsNone(infer("""
            def change(callback):
                global len
                len = callback

            def probe():
                return len(())
        """))

    def test_sibling_global_write_invalidates_plain_function_binding(self):
        self.assertIsNone(infer("""
            def transform():
                return 42

            def change(callback):
                global transform
                transform = callback

            def probe():
                return transform()
        """))

    def test_imported_alias_cannot_revive_a_volatile_function(self):
        module = "from other import transform as imported\ndef probe(): return imported()\n"
        other = textwrap.dedent("""
            def transform():
                return 42

            def change(callback):
                global transform
                transform = callback
        """)
        model = Semantic([Source("sample.py", ast.parse(module), module),
                          Source("other.py", ast.parse(other), other)])
        rows = {r["function"]: r["return_types"] for r in model.report()["functions"]}
        self.assertIsNone(rows["sample:probe"])
        self.assertEqual(rows["other:transform"], ["int"])

    def test_nested_global_write_is_not_confused_with_local_declaration(self):
        self.assertIsNone(infer("""
            def configure():
                def callback():
                    global len
                    del len
                    len = external_callback
                return callback

            def probe():
                return len(())
        """))

    def test_comprehension_walrus_statically_reserves_outer_local(self):
        self.assertIsNone(infer("""
            def probe():
                if False:
                    [(len := x) for x in ()]
                return len(())
        """))

    def test_match_capture_statically_reserves_outer_local(self):
        self.assertIsNone(infer("""
            def probe():
                if False:
                    match external:
                        case len:
                            pass
                return len(())
        """))

    def test_exception_target_statically_reserves_outer_local(self):
        self.assertIsNone(infer("""
            def probe():
                if False:
                    try:
                        pass
                    except Exception as len:
                        pass
                return len(())
        """))

    def test_global_read_and_nonlocal_assignment_do_not_shadow_builtin(self):
        self.assertEqual(infer("""
            def local():
                len = 42
                def nested():
                    nonlocal len
                    len = 17

            def untouched():
                global len
                return len(())

            def probe():
                return len(())
        """), ["int"])
