from .database import search, unsafe_search
from .validation import quantity

class Shop:
    def __init__(self, db):
        self.db = db

    def search(self, name):
        return search(self.db, name)

    def unsafe_lookup(self, name):
        return unsafe_search(self.db, name)

    def order(self, customer, product, count):
        self.db.execute("INSERT INTO orders VALUES (?, ?, ?)", (customer, product, quantity(count)))

    def totals(self):
        return self.db.execute("SELECT COUNT(*), COALESCE(SUM(quantity)*50, 0) FROM orders").fetchone()
