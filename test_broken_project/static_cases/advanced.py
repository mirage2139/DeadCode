"""Synthetic static fixtures. Do not execute."""
import asyncio  # GT: unused_asyncio
import json
import pickle
import sqlite3
import subprocess

class Base:
    def run(self, value):
        return eval(value)  # GT: inherited

class Derived(Base):
    pass

def inherited_flow():
    instance = Derived()
    alias = instance
    return alias.run(input())

async def source():
    return input()

async def async_flow():
    value = await source()
    return eval(value)  # GT: async

def shell_flow():
    return subprocess.run(input(), shell=True)  # GT: shell

def deserialize_flow():
    return pickle.loads(input().encode())  # GT: pickle

def json_control():
    return json.loads(input())  # GT: safe_json

def direct_sql_flow():
    db = sqlite3.connect(":memory:")
    return db.execute("SELECT name FROM users WHERE name='" + input() + "'")  # GT: direct_sql

def container_flow():
    data = {"query": input(), "constant": "1"}
    return eval(data["query"])  # GT: container

def container_control():
    data = {"query": input(), "constant": "1"}
    return eval(data["constant"])  # GT: safe_container

def path_flow():
    return open(input()).read()  # GT: path

def unreachable_control():
    if False:
        return eval(input())  # GT: unreachable_sink
    return 0

def branch_control():
    value = input()
    if True:
        value = "1"
    return eval(value)  # GT: branch

def secret_example():
    api_key = "DEMO-NOT-A-REAL-KEY"  # GT: secret
    return api_key

def placeholder_control():
    api_key = "your_api_key"  # GT: placeholder
    return api_key
