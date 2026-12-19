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
    return eval(callback_flow())  # GT: callback

class Report:
    def render(self):
        return eval(self.expression)  # GT: alias

def alias_flow():
    report = Report()
    alias = report
    alias.expression = input()
    return report.render()

def safe_overwrite():
    value = input()
    value = "1+1"
    return eval(value)  # GT: overwrite

def independent_fields():
    report = Report()
    report.note = input()
    report.expression = "1+1"
    return report.render()

class IndependentReport:
    def render(self):
        return eval(self.expression)  # GT: isolated_fields

def isolated_field_control():
    report = IndependentReport()
    alias = report
    alias.note = input()
    report.expression = "1+1"
    return report.render()
