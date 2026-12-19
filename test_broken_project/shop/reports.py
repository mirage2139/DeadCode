from .service import Shop

def summary(shop: Shop):
    return shop.totals()

def legacy_report():
    try:
        int("not a number")
    except:  # GT: bare
        pass
