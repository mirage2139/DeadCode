import sqlite3

def connect():
    db = sqlite3.connect(":memory:")
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
    CREATE TABLE users(name TEXT PRIMARY KEY, salt BLOB NOT NULL,
                       digest BLOB NOT NULL, role TEXT NOT NULL);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT REFERENCES users(name),
                        product TEXT NOT NULL, quantity INTEGER NOT NULL,
                        unit_price INTEGER NOT NULL, status TEXT NOT NULL);
    """)
    return db

def search(db, name):
    return db.execute("SELECT name FROM users WHERE name = ?", (name,)).fetchall()  # GT: safe_sql

def unsafe_search(db, name):
    # Static-only; not called by application code.
    return db.execute("SELECT name FROM users WHERE name = '" + name + "'").fetchall()  # GT: sql
