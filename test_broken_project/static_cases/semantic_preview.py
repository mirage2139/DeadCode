"""Static-only examples of return type inference, not application code."""


def select_discount(member):
    if member:
        discount = 15
    else:
        discount = "none"
    return discount


def as_receipt(value):
    return value


def receipt_number():
    return as_receipt(16)


def receipt_text():
    return as_receipt("receipt")


def optional_receipt(available):
    if available:
        return receipt_text()


def unmodeled_provider(provider):
    return provider()


def calculation():
    amount = 12
    return amount * 3


def keyword_receipt(*, value="receipt"):
    return value


def default_receipt():
    return keyword_receipt()


def conditional_pair(member):
    if member:
        tag = 1
        value = "receipt"
    else:
        tag = 2
        value = 10
    if tag == 1:
        return value
    return value + 2


def none_fallback(value):
    if value is None:
        return value
    return 0


def first_available():
    return "receipt" or "fallback"


def named_argument():
    return keyword_receipt(value=22)
