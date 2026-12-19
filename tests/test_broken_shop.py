"""Runtime and scoring regressions for the intentionally broken demo."""
import asyncio
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

FIXTURE = Path(__file__).resolve().parents[1] / "test_broken_project"
sys.path.insert(0, str(FIXTURE))
import main as demo
from shop.api import API
from shop.database import connect
from shop.service import Shop
from run_benchmark import evaluate, score


class ShopTests(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        self.addCleanup(self.db.close)
        self.shop = Shop(self.db)
        # Lower the work factor only in these tests to keep the matrix fast.
        import shop.auth as auth
        original = auth.hashlib.pbkdf2_hmac
        patcher = patch.object(auth.hashlib, "pbkdf2_hmac",
                               side_effect=lambda algorithm, password, salt, _: original(algorithm, password, salt, 10))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.shop.seed()
        self.alice = self.shop.accounts.login("Alice", "demo-alice")
        self.bob = self.shop.accounts.login("Bob", "demo-bob-1")
        self.admin = self.shop.accounts.login("admin", "demo-admin")

    def test_registration_login_roles(self):
        new = self.shop.accounts.register("Eve", "password-demo")
        self.assertEqual(new.role, "customer")
        self.assertEqual(self.shop.accounts.login("Eve", "password-demo"), new)
        with self.assertRaises(ValueError):
            self.shop.accounts.register("Eve", "password-demo")
        with self.assertRaises(ValueError):
            self.shop.accounts.login("Eve", "wrong")
        with self.assertRaises(PermissionError):
            self.shop.accounts.list_users(new)
        self.assertIn(("Eve", "customer"), self.shop.accounts.list_users(self.admin))

    def test_order_ownership_and_payment(self):
        order = self.shop.order(self.alice.name, "Keyboard", 2)
        self.assertEqual(len(self.shop.orders(self.bob)), 0)
        self.assertEqual(len(self.shop.orders(self.admin)), 1)
        with self.assertRaises(PermissionError):
            asyncio.run(self.shop.pay(self.bob, order))
        with self.assertRaises(PermissionError):
            self.shop.cancel(self.bob, order)
        self.assertEqual(asyncio.run(self.shop.pay(self.alice, order)), "approved")
        with self.assertRaises(ValueError):
            asyncio.run(self.shop.pay(self.alice, order))
        with self.assertRaises(ValueError):
            self.shop.cancel(self.alice, order)
        self.assertEqual(self.shop.totals(), (1, 100))

    def test_invalid_order_cancel_and_safe_sql(self):
        for customer, product, count in (("Unknown", "Mouse", 1), ("Alice", "Unknown", 1),
                                         ("Alice", "Mouse", 0), ("Alice", "Mouse", 101)):
            with self.assertRaises(ValueError):
                self.shop.order(customer, product, count)
        order = self.shop.order("Alice", "Mouse", 1)
        self.shop.cancel(self.alice, order)
        self.assertEqual(self.shop.totals(), (0, 0))
        self.assertEqual(self.shop.search("' OR 1=1 --"), [])

    def test_api_sessions_and_orders(self):
        api = API(self.shop)
        self.assertEqual(api.dispatch("GET", "/catalog", {})[0], 200)
        self.assertEqual(api.dispatch("GET", "/orders", {})[0], 401)
        _, login = api.dispatch("POST", "/login", {"name": "Alice", "password": "demo-alice"})
        token = login["token"]
        status, created = api.dispatch("POST", "/orders", {"product": "Mouse", "quantity": 2}, token)
        self.assertEqual(status, 201)
        self.assertEqual(api.dispatch("POST", "/pay", created, token)[1]["status"], "approved")
        with self.assertRaises(PermissionError):
            api.dispatch("GET", "/admin", {}, token)
        self.assertEqual(api.dispatch("POST", "/logout", {}, token)[0], 200)
        self.assertEqual(api.dispatch("GET", "/orders", {}, token)[0], 401)

    def test_menu_never_uses_unsafe_functions(self):
        choices = ["2", "Alice", "demo-alice", "4", "Keyboard", "2", "5", "6", "1", "8", "0"]
        with patch("builtins.input", side_effect=choices), patch.object(
            Shop, "unsafe_lookup", side_effect=AssertionError("unsafe lookup called")
        ), redirect_stdout(io.StringIO()) as output:
            demo.menu(self.shop)
        self.assertIn("approved", output.getvalue())
        self.assertIn("Admin only", output.getvalue())
        self.assertNotIn("shop.lab", sys.modules)
        self.assertNotIn("static_cases.advanced", sys.modules)

    def test_ctrl_c_and_eof(self):
        for error in (KeyboardInterrupt, EOFError):
            with self.subTest(error=error), patch.object(sys, "argv", ["main.py"]), patch(
                "builtins.input", side_effect=error
            ), redirect_stdout(io.StringIO()) as output:
                demo.main()
            self.assertIn("Session closed.", output.getvalue())

    def test_process_smoke(self):
        result = subprocess.run([sys.executable, str(FIXTURE / "main.py"), "--self-test"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Self-test passed", result.stdout)


class GroundTruthTests(unittest.TestCase):
    def test_metrics_and_empty_denominator(self):
        a, b, c = ("R", "a", 1), ("R", "a", 2), ("R", "a", 3)
        result = score({a, c}, {a, b}, {c})
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (1, 1, 1))
        self.assertEqual((result["precision"], result["recall"]), (0.5, 0.5))
        self.assertEqual(result["negative_controls_passed"], 0)
        self.assertIsNone(score(set(), set(), set())["precision"])

    def test_baseline_quality_floor(self):
        result = evaluate(FIXTURE)
        # Do not freeze known misses: improvements may pass strict scoring later.
        self.assertEqual(result["fp"], 0)
        self.assertLessEqual(result["fn"], 1)
        self.assertEqual(result["negative_controls_passed"], result["negative_controls_total"])
        self.assertGreaterEqual(result["graph_matched"], 2)
        self.assertGreaterEqual(result["audit_profile_delta"], 0)

if __name__ == "__main__":
    unittest.main()
