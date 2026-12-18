"""Static-only fixtures. Never called by the interactive menu."""
from .database import connect, unsafe_search, search
from .validation import normalize

def cross_module():
    with connect() as db:
        return unsafe_search(db, normalize(input()))

def safe_query():
    with connect() as db:
        return search(db, normalize(input()))

def invoke(callback, value):
    return callback(value)

def callback_flow():
    return invoke(normalize, input())

def dynamic_execution():
    return eval(callback_flow())

class Report:
    def render(self):
        return eval(self.expression)

def alias_flow():
    report = Report()
    alias = report
    alias.expression = input()
    return report.render()

def safe_overwrite():
    value = input()
    value = "1+1"
    return eval(value)

def independent_fields():
    report = Report()
    report.note = input()
    report.expression = "1+1"
    return report.render()
