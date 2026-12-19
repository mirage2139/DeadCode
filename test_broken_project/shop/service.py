from .database import search, unsafe_search
from .validation import quantity
from .users import Accounts
from .payments import DemoPayment, process_payment

CATALOG = {"Keyboard": 50, "Mouse": 25, "Monitor": 150}

class Shop:
    def __init__(self, db):
        self.db = db
        self.accounts = Accounts(db)
        self.payment = DemoPayment()

    def seed(self):
        self.accounts._create("admin", "demo-admin", "admin")
        self.accounts.register("Alice", "demo-alice")
        self.accounts.register("Bob", "demo-bob-1")

    def search(self, name):
        return search(self.db, name)

    def unsafe_lookup(self, name):
        # Static-only legacy method.
        return unsafe_search(self.db, name)

    def order(self, customer, product, count):
        if not self.search(customer):
            raise ValueError("Unknown customer")
        if product not in CATALOG:
            raise ValueError("Unknown product")
        cursor = self.db.execute(
            "INSERT INTO orders(customer,product,quantity,unit_price,status) VALUES (?,?,?,?,?)",
            (customer, product, quantity(count), CATALOG[product], "pending"))
        self.db.commit()
        return cursor.lastrowid

    def orders(self, actor):
        if actor.role == "admin":
            return self.db.execute("SELECT * FROM orders ORDER BY id").fetchall()
        return self.db.execute("SELECT * FROM orders WHERE customer=? ORDER BY id", (actor.name,)).fetchall()

    def _pending(self, actor, order_id):
        row = self.db.execute("SELECT customer,quantity,unit_price,status FROM orders WHERE id=?", (order_id,)).fetchone()
        if row is None or (row[0] != actor.name and actor.role != "admin"):
            raise PermissionError("Order not accessible")
        if row[3] != "pending":
            raise ValueError("Order is not pending")
        return row

    async def pay(self, actor, order_id):
        row = self._pending(actor, order_id)
        result = await process_payment(self.payment, row[1] * row[2])
        self._pending(actor, order_id)
        self.db.execute("UPDATE orders SET status=? WHERE id=?", ("paid", order_id))
        self.db.commit()
        return result

    def cancel(self, actor, order_id):
        self._pending(actor, order_id)
        self.db.execute("UPDATE orders SET status=? WHERE id=?", ("cancelled", order_id))
        self.db.commit()

    def totals(self):
        return self.db.execute("SELECT COUNT(*), COALESCE(SUM(quantity*unit_price), 0) FROM orders WHERE status != 'cancelled'").fetchone()
