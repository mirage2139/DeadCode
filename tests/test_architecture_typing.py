"""Public behavior of the opt-in type-checking import filter."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from flowtrellis.architecture import architecture_report
from flowtrellis.cli import main


class ArchitectureTyping(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, rel, code=""):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")
        return path

    def cli(self, *args, format="json"):
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            status = main(["architecture-preview", str(self.root), "--format", format, *args])
        return status, json.loads(stdout.getvalue()) if format == "json" else stdout.getvalue()

    def filtered(self):
        return architecture_report(self.root, exclude_type_checking_imports=True)

    def test_direct_and_qualified_aliases_record_import_and_guard_locations(self):
        self.put("app.py", "import typing as t\nfrom typing import TYPE_CHECKING as Tc\n"
                 "if t.TYPE_CHECKING:\n    import local_a\n"
                 "if Tc:\n    def load():\n        import local_b\n")
        self.put("local_a.py")
        self.put("local_b.py")
        default = architecture_report(self.root)
        self.assertNotIn("excluded_type_checking_imports", default)
        self.assertEqual(len(default["edges"]), 2)
        filtered = self.filtered()
        self.assertEqual(filtered["edges"], [])
        self.assertEqual(filtered["excluded_type_checking_imports"], [
            {"source": "app", "target": "local_a", "path": "app.py", "line": 4,
             "phase": "module-scope", "guard_line": 3},
            {"source": "app", "target": "local_b", "path": "app.py", "line": 7,
             "phase": "function-local", "guard_line": 5},
        ])

    def test_else_on_negated_guard_and_ordinary_arm_are_distinguished(self):
        self.put("app.py", "from typing import TYPE_CHECKING\n"
                 "if not TYPE_CHECKING:\n    import driver\nelse:\n    import typeshed\n"
                 "if TYPE_CHECKING:\n    import typeshed\nelse:\n    import driver\n")
        self.put("driver.py")
        self.put("typeshed.py")
        filtered = self.filtered()
        self.assertEqual([(edge["target"], edge["line"]) for edge in filtered["edges"]],
                         [("driver", 3), ("driver", 9)])
        self.assertEqual([(edge["target"], edge["guard_line"]) for edge in filtered["excluded_type_checking_imports"]],
                         [("typeshed", 2), ("typeshed", 6)])

    def test_filter_changes_opt_in_cycle_and_policy_but_not_default(self):
        self.put("app.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import typeshed\n")
        self.put("typeshed.py", "import app\n")
        path = self.put("policy.toml", 'version=1\n[[forbid]]\nid="graph"\nsource="app"\ntarget="typeshed"\n')
        args = ("--policy", str(path), "--fail-on-cycle", "module-scope", "--root", "app")
        status, original = self.cli(*args)
        self.assertEqual(status, 1)
        self.assertEqual(original["boundary_rules"][0]["status"], "violation")
        self.assertTrue(original["cycles"])
        status, filtered = self.cli(*args, "--exclude-type-checking-imports")
        self.assertEqual(status, 0)
        self.assertEqual(filtered["boundary_rules"][0]["status"], "no-observed-path")
        self.assertFalse(filtered["cycles"])
        self.assertEqual(filtered["reachability"]["reachable_modules"], ["app"])
        self.assertEqual(filtered["coupling"]["modules"][0]["fan_out"], 0)

    def test_same_edge_also_imported_normally_preserves_violation_and_runtime_site(self):
        self.put("app.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import typeshed\n"
                 "def load():\n    import typeshed\n")
        self.put("typeshed.py")
        path = self.put("policy.toml", 'version=1\n[[forbid]]\nid="graph"\nsource="app"\ntarget="typeshed"\n')
        args = ("--policy", str(path), "--exclude-type-checking-imports")
        status, filtered = self.cli(*args)
        self.assertEqual(status, 1)
        self.assertEqual(filtered["boundary_rules"][0]["witness"][0]["line"], 5)
        self.assertIn('Type-checking only "app.py":3', self.cli(*args, format="text")[1])

    def test_shadowed_and_unproven_symbols_keep_the_import(self):
        self.put("target.py")
        for code in (
                "import flags as typing\nif typing.TYPE_CHECKING:\n    import target\n",
                "from .typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import target\n",
                "from typing import TYPE_CHECKING\nTYPE_CHECKING = True\nif TYPE_CHECKING:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\nif condition:\n    tc = True\nif tc:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\nfrom flags import *\nif tc:\n    import target\n",
                "if TYPE_CHECKING:\n    import target\nfrom typing import TYPE_CHECKING\n",
                "if condition:\n    from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\ndef mutate():\n    global tc\n    tc = True\n"
                "mutate()\nif tc:\n    import target\n",
                "import typing as t\nt.TYPE_CHECKING = True\nif t.TYPE_CHECKING:\n    import target\n",
                "import typing as qt\nqt = flags\nif qt.TYPE_CHECKING:\n    import target\n",
                "import typing as qt\nsecond = qt\nsecond = flags\nif second.TYPE_CHECKING:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\n[(tc := True) for n in range(1)]\n"
                "if tc:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\nif tc or condition:\n    import target\n",
                "from typing import TYPE_CHECKING as tc\ndef f(tc):\n    if tc:\n        import target\n",
        ):
            with self.subTest(code=code):
                self.put("app.py", code)
                data = self.filtered()
                self.assertEqual(data["excluded_type_checking_imports"], [])
                self.assertTrue(any(e["target"] == "target" for e in data["edges"]))

    def test_local_typing_or_ambiguous_typing_are_not_guessed(self):
        self.put("app.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import target\n")
        self.put("target.py")
        self.put("typing.py", "TYPE_CHECKING = True\n")
        self.assertEqual(self.filtered()["excluded_type_checking_imports"], [])
        self.assertTrue(any(edge["target"] == "target" for edge in self.filtered()["edges"]))
        self.put("src/typing.py", "TYPE_CHECKING = False\n")
        data = self.filtered()
        self.assertFalse(data["complete"])
        self.assertIn("typing is local or ambiguous", data["scope"])
        self.assertEqual(data["excluded_type_checking_imports"], [])

    def test_local_package_on_declared_import_path_blocks_filter_even_when_excluded(self):
        self.put("apps/api/src/app.py", "import typing as t\nif t.TYPE_CHECKING:\n    import target\n")
        self.put("apps/api/src/target.py")
        self.put("libs/common/src/typing/__init__.py", "TYPE_CHECKING = True\n")
        self.put("libs/common/src/other.py")
        roots = ("--source-root", "apps/api/src", "--source-root", "libs/common/src")
        for _ in range(2):
            status, data = self.cli(*roots, "--exclude-type-checking-imports")
            self.assertEqual(status, 0)
            self.assertEqual(data["excluded_type_checking_imports"], [])
            self.assertTrue(any(e["target"] == "target" for e in data["edges"]))
            self.assertIn("typing is local or ambiguous", data["scope"])
            self.put("pyproject.toml", '[tool.deadcode-suite]\nexclude = ["libs/common/src/typing"]')

    def test_constant_flag_mutation_in_other_module_keeps_all_edges(self):
        self.put("app.py", "import mutator\nfrom typing import TYPE_CHECKING\n"
                 "if TYPE_CHECKING:\n    import target\n")
        self.put("target.py")
        for code in ("import typing\nsetattr(typing, 'TYPE_CHECKING', True)\n",
                     "import builtins, typing\nbuiltins.delattr(typing, 'TYPE_CHECKING')\n"):
            with self.subTest(code=code):
                self.put("mutator.py", code)
                data = self.filtered()
                self.assertEqual(data["excluded_type_checking_imports"], [])
                self.assertIn("explicitly mutate TYPE_CHECKING", data["scope"])
                self.assertTrue(any(e["target"] == "target" for e in data["edges"]))

    def test_sdk_rejects_non_boolean_option(self):
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            architecture_report(self.root, exclude_type_checking_imports="False")
