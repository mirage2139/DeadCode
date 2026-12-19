"""Frozen hand-authored sites, independent of analyzer outputs.

A + means the scoped finding is expected; a - is its negative control.
The marker is removed before files are given to scanners. Never run fixtures.
"""
from pathlib import Path
import json
import textwrap

CASES = []
def case(category, positive, source):
    lines = textwrap.dedent(source).strip().splitlines()
    anchors = [i for i, line in enumerate(lines, 1) if line.endswith(" # SITE")]
    assert len(anchors) == 1
    CASES.append((category, positive, anchors[0], "\n".join(line.removesuffix(" # SITE") for line in lines) + "\n"))

# Import usage, aliases, annotation references, explicit exports.
for positive, source in [
    (True, "import os as filesystem_a # SITE\nprint('hello')"),
    (True, "from pathlib import Path as path_type_b # SITE\nprint(12)"),
    (True, "import math as arithmetic_c # SITE\nvalue = 1"),
    (False, "import math # SITE\nprint(math.pi)"),
    (False, "from pathlib import Path # SITE\ndef read(p: Path):\n    return p.name"),
    (False, "from pathlib import Path as P # SITE\n__all__ = ['P']"),
    (False, "import os as system # SITE\nprint(system.name)"),
]: case("unused_import", positive, source)
for positive, source in [
    (True, "def f():\n    counter_a = 1 # SITE\n    return 2"),
    (True, "def f(a):\n    offset_b = a + 1 # SITE\n    return a"),
    (True, "def f():\n    label_c = 'x' # SITE\n    print('y')"),
    (False, "def f():\n    x = 1 # SITE\n    return x"),
    (False, "def f():\n    x = 1 # SITE\n    def g():\n        return x\n    return g()"),
    (False, "def f(a):\n    x = a # SITE\n    return str(x)"),
]: case("unused_local", positive, source)
for positive, source in [
    (True, "def f():\n    return 1\n    print('dead') # SITE"),
    (True, "def f():\n    raise ValueError()\n    print('dead') # SITE"),
    (True, "def f(x):\n    for i in x:\n        continue\n        print(i) # SITE"),
    (True, "def f(x):\n    for i in x:\n        break\n        print(i) # SITE"),
    (False, "def f(x):\n    if x:\n        return 1\n    print('live') # SITE"),
    (False, "def f(x):\n    if x:\n        raise ValueError()\n    return 3 # SITE"),
    (False, "def f(x):\n    for i in x:\n        if i:\n            continue\n        print(i) # SITE"),
]: case("unreachable", positive, source)
for positive, source in [
    (True, "def f(x):\n    return eval(x) # SITE"),
    (True, "import builtins as b\ndef f(x):\n    return b.eval(x) # SITE"),
    (True, "def f():\n    return eval('2+2') # SITE"),
    (False, "import ast\ndef f(x):\n    return ast.literal_eval(x) # SITE"),
    (False, "def f(x):\n    return int(x) # SITE"),
    (False, "def f(x):\n    return str(x) # SITE"),
]: case("eval_call", positive, source)
for positive, source in [
    (True, "import subprocess\ndef f(x):\n    subprocess.run(x, shell=True) # SITE"),
    (True, "from subprocess import Popen as spawn\ndef f(x):\n    spawn(x, shell=True) # SITE"),
    (True, "import subprocess as sp\ndef f(x):\n    sp.call(x, shell=True) # SITE"),
    (False, "import subprocess\ndef f(x):\n    subprocess.run(['echo', x], shell=False) # SITE"),
    (False, "import subprocess\ndef f(x):\n    subprocess.run(['echo', x]) # SITE"),
    (False, "def f(x):\n    return x.upper() # SITE"),
]: case("shell_true", positive, source)
for positive, source in [
    (True, "import pickle\ndef f(x):\n    return pickle.loads(x) # SITE"),
    (True, "from pickle import load as restore\ndef f(x):\n    return restore(x) # SITE"),
    (True, "import pickle as p\ndef f(x):\n    return p.load(x) # SITE"),
    (False, "import json\ndef f(x):\n    return json.loads(x) # SITE"),
    (False, "import pickle\ndef f(x):\n    return pickle.dumps(x) # SITE"),
    (False, "import ast\ndef f(x):\n    return ast.literal_eval(x) # SITE"),
]: case("pickle_load", positive, source)
for positive, source in [
    (True, "import hashlib\ndef f(x):\n    return hashlib.md5(x) # SITE"),
    (True, "from hashlib import sha1 as digest\ndef f(x):\n    return digest(x) # SITE"),
    (True, "import hashlib\ndef f(password):\n    return hashlib.md5(password.encode()) # SITE"),
    (False, "import hashlib\ndef f(x):\n    return hashlib.sha256(x) # SITE"),
    (False, "import hashlib\ndef f(x):\n    return hashlib.blake2b(x) # SITE"),
    (False, "import hashlib\ndef f(x):\n    return hashlib.sha512(x) # SITE"),
]: case("weak_hash", positive, source)
for positive, source in [
    (True, "import requests\ndef f(url):\n    return requests.get(url, verify=False) # SITE"),
    (True, "import ssl\ndef f():\n    return ssl._create_unverified_context() # SITE"),
    (True, "import requests as r\ndef f(url):\n    return r.post(url, verify=False) # SITE"),
    (False, "import ssl\ndef f():\n    return ssl.create_default_context() # SITE"),
    (False, "import requests\ndef f(url):\n    return requests.get(url, verify=True) # SITE"),
    (False, "import requests\ndef f(url):\n    return requests.get(url) # SITE"),
]: case("tls_disabled", positive, source)
for positive, source in [
    (True, "try:\n    int('x')\nexcept: # SITE\n    print('bad')"),
    (True, "def f(x):\n    try:\n        return int(x)\n    except: # SITE\n        return 0"),
    (True, "try:\n    print(1)\nexcept: # SITE\n    raise"),
    (False, "try:\n    int('x')\nexcept ValueError: # SITE\n    print('bad')"),
    (False, "try:\n    print(1)\nexcept Exception: # SITE\n    raise"),
    (False, "try:\n    print(1)\nexcept (ValueError, TypeError): # SITE\n    raise"),
]: case("bare_except", positive, source)
# The taint labels concern stdin -> eval, not generic presence of eval.
for positive, source in [
    (True, "eval(input()) # SITE"),
    (True, "data = input()\ncopy = data\neval(copy) # SITE"),
    (True, "def fetch():\n    return input()\neval(fetch()) # SITE"),
    (True, "def run(value):\n    eval(value) # SITE\nrun(input())"),
    (True, "class Runner:\n    def __init__(self, value):\n        self.value = value\n    def run(self):\n        eval(self.value) # SITE\nr = Runner(input())\nr.run()"),
    (True, "data = {'value': input()}\neval(data['value']) # SITE"),
    (False, "data = input()\ndata = '2+2'\neval(data) # SITE"),
    (False, "data = input()\neval('2+2') # SITE"),
    (False, "data = input()\neval(str(42)) # SITE"),
    (False, "def run(value):\n    eval(value) # SITE\nrun('2+2')"),
    (False, "data = {'safe': '2+2', 'other': input()}\neval(data['safe']) # SITE"),
    (False, "class Runner:\n    def __init__(self, value):\n        self.value = value\n    def run(self):\n        eval(self.value) # SITE\nr = Runner('2+2')\nr.run()"),
]: case("stdin_eval_flow", positive, source)

def materialize(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    truth = []
    for i, (category, positive, line, source) in enumerate(CASES):
        # Opaque names avoid leaking expected category into the source path.
        name = f"sample_{i:03d}.py"
        (root / name).write_text(source, encoding="utf-8")
        truth.append(dict(path=name, line=line, category=category, positive=positive))
    return truth

if __name__ == "__main__":
    import sys
    root = Path(sys.argv[1])
    print(json.dumps(materialize(root), indent=2))
