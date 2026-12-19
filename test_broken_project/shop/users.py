from dataclasses import dataclass
from .auth import credentials, verify

@dataclass(frozen=True)
class User:
    name: str
    role: str

class Accounts:
    def __init__(self, db):
        self.db = db

    def register(self, name, password):
        return self._create(name, password, "customer")

    def _create(self, name, password, role):
        name = name.strip()
        if not name or len(name) > 40 or len(password) < 8:
            raise ValueError("Name: 1..40 characters; password: at least 8")
        if self.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
            raise ValueError("User already exists")
        salt, digest = credentials(password)
        self.db.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (name, salt, digest, role))
        self.db.commit()
        return User(name, role)

    def login(self, name, password):
        row = self.db.execute("SELECT salt,digest,role FROM users WHERE name=?", (name,)).fetchone()
        if row is None or not verify(password, row[0], row[1]):
            raise ValueError("Invalid credentials")
        return User(name, row[2])

    def list_users(self, actor):
        if actor is None or actor.role != "admin":
            raise PermissionError("Admin only")
        return self.db.execute("SELECT name,role FROM users ORDER BY name").fetchall()
