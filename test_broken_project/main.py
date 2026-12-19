import argparse
import asyncio
from contextlib import closing
from shop.database import connect
from shop.service import Shop, CATALOG
from shop.reports import summary

def self_test():
    with closing(connect()) as db:
        shop = Shop(db)
        shop.seed()
        alice = shop.accounts.login("Alice", "demo-alice")
        assert shop.search("Alice") == [("Alice",)]
        assert shop.search("' OR 1=1 --") == []
        order = shop.order(alice.name, "Keyboard", 2)
        assert asyncio.run(shop.pay(alice, order)) == "approved"
        assert summary(shop) == (1, 100)
    print("Self-test passed")

def menu(shop):
    actor = None
    while True:
        print("\nBROKEN SHOP |", actor.name + " (" + actor.role + ")" if actor else "guest")
        print("1 Register  2 Login  3 Catalog  4 Create order")
        print("5 Orders    6 Pay    7 Cancel   8 Admin report")
        print("9 Logout    0 Exit")
        try:
            choice = input("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                shop.accounts.register(input("Name: "), input("Demo password: "))
                print("Registered")
            elif choice == "2":
                actor = shop.accounts.login(input("Name: "), input("Demo password: "))
                print("Logged in")
            elif choice == "3":
                for product, price in CATALOG.items():
                    print(product, price, "credits")
            elif choice == "9":
                actor = None
            elif choice in {"4", "5", "6", "7", "8"}:
                if actor is None:
                    print("Login first")
                    continue
                actions(shop, actor, choice)
            else:
                print("Unknown option")
        except (ValueError, PermissionError) as exc:
            print("Error:", exc)

def actions(shop, actor, choice):
    if choice == "4":
        print("Order ID:", shop.order(actor.name, input("Product: "), int(input("Quantity: "))))
    elif choice == "5":
        for row in shop.orders(actor):
            print(row)
    elif choice == "6":
        print(asyncio.run(shop.pay(actor, int(input("Order ID: ")))))
    elif choice == "7":
        shop.cancel(actor, int(input("Order ID: ")))
        print("Cancelled")
    elif choice == "8":
        print("Users:", shop.accounts.list_users(actor))
        print("Orders, total:", summary(shop))

def main():
    parser = argparse.ArgumentParser(description="Local disposable shop demo")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--api", action="store_true", help="Run local API on 127.0.0.1:8765")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            return
        with closing(connect()) as db:
            shop = Shop(db)
            shop.seed()
            if args.api:
                from shop.api import serve
                serve(shop)
            else:
                menu(shop)
    except (KeyboardInterrupt, EOFError):
        print("\nSession closed.")

if __name__ == "__main__":
    main()
