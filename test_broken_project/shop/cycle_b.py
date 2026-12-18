def suffix():
    return "-local"

def alternate():
    from .cycle_a import label
    return label()
