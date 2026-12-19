"""Small manually labelled alias and dispatch examples for static benchmarking."""


class Parcel:
    def __init__(self, value):
        self.payload = value

    def replace(self, value):
        self.payload = value

    def read(self):
        return self.payload


class SpecialParcel(Parcel):
    def read(self):
        return "special"


def direct_read():
    return Parcel(5).read()


def inherited_dispatch():
    return SpecialParcel(5).read()


def isolated_instances():
    first = Parcel(5)
    second = Parcel("other")
    second.replace(False)
    return first.payload


def update_through_alias():
    parcel = Parcel(5)
    alias = parcel
    alias.replace("updated")
    return parcel.payload


def update_list():
    items = [1]
    alias = items
    alias.append("new")
    return items[1]


def pass_reference(items):
    items[0] = b"updated"


def interprocedural_write():
    values = [1]
    pass_reference(values)
    return values[0]


def alternate_mutation(flag):
    data = {"status": 1}
    if flag:
        data["status"] = "ready"
    return data["status"]


def opaque_call(callback):
    parcel = Parcel(5)
    callback(parcel)
    return parcel.payload


def alias_identity():
    parcel = Parcel(5)
    alias = parcel
    return alias is parcel


def return_record():
    return Parcel("ok")
