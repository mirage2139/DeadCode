import os  # GT: unused_import

def quantity(value):
    if not 1 <= value <= 100:
        raise ValueError("Quantity must be 1..100")
    return value

def normalize(value):
    return value.strip()

def forgotten():
    return "unused"
    print("unreachable")  # GT: unreachable
