import argparse
from shop.database import connect
from shop.service import Shop
from shop.reports import summary

def self_test():
    with connect() as db:
        shop = Shop(db)
        assert len(shop.search("Alice")) == 1
        assert shop.search("' OR 1=1 --") == []
        shop.order("Alice", "Keyboard", 2)
        assert summary(shop) == (1, 100)
    print("Self-test passed")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    with connect() as db:
        shop = Shop(db)
        while True:
            print("\nBROKEN SHOP | local demo\n1 Search users\n2 Create order\n3 Report\n0 Exit")
            try:
                choice = input("> ").strip()
                if choice == "0":
                    return
                if choice == "1":
                    print(shop.search(input("Name: ")))
                elif choice == "2":
                    shop.order(input("Customer: "), input("Product: "), int(input("Quantity: ")))
                    print("Order created")
                elif choice == "3":
                    print("Orders, total:", summary(shop))
                else:
                    print("Unknown option")
            except (ValueError, EOFError) as exc:
                if isinstance(exc, EOFError):
                    return
                print("Invalid input:", exc)

if __name__ == "__main__":
    main()
