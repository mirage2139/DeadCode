import sqlite3

def connect():
    db = sqlite3.connect(":memory:")
    db.executescript("""
    CREATE TABLE users(name TEXT);
    INSERT INTO users VALUES ('Alice'), ('Bob');
    CREATE TABLE orders(customer TEXT, product TEXT, quantity INTEGER);
    """)
    return db

def search(db, name):
    return db.execute("SELECT name FROM users WHERE name = ?", (name,)).fetchall()

def unsafe_search(db, name):
    return db.execute("SELECT name FROM users WHERE name = '" + name + "'").fetchall()
