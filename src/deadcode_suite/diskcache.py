"""Opt-in local trusted JSON cache of complete taint results, never executable data."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from ._version import __version__
from .model import Finding, TraceStep

MAX_BYTES = 16 * 1024 * 1024


class TaintCache:
    def __init__(self, directory, root):
        supplied = Path(directory).absolute()
        if supplied.is_symlink() or getattr(supplied, "is_junction", lambda: False)():
            raise ValueError("cache directory must not be a symlink or junction")
        self.directory = supplied.resolve()
        if self.directory.is_relative_to(root) or root.is_relative_to(self.directory):
            raise ValueError("cache directory must be outside and separate from the scan root")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            info = self.directory.stat()
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError("cache directory must be private and owned by the scanner user")
        self.path = self.directory / (hashlib.sha256(str(root).encode()).hexdigest() + ".json")
        self.hit = False

    def key(self, sources):
        digest = hashlib.sha256()
        for value in (str(sys.implementation.name), sys.version, __version__, "taint-v1"):
            digest.update(value.encode() + b"\0")
        # Editable installs can change implementation without a version bump.
        for file in sorted(Path(__file__).parent.rglob("*.py")):
            digest.update(file.relative_to(Path(__file__).parent).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(file.read_bytes()).digest())
        for source in sorted(sources, key=lambda s: s.path):
            digest.update(json.dumps(source.path, ensure_ascii=True).encode() + b"\0")
            digest.update(hashlib.sha256(source.text.encode("utf-8", "surrogatepass")).digest())
        return digest.hexdigest()

    def load(self, key, paths):
        self.hit = False
        try:
            if self.path.is_symlink() or not self.path.is_file():
                return None
            with self.path.open("rb") as file:
                raw = file.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return None
            data = json.loads(raw)
            if data["key"] != key or not isinstance(data["findings"], list) or data["checksum"] != self.checksum(data["findings"]):
                return None
            results = []
            for item in data["findings"]:
                item = dict(item)
                item["trace"] = tuple(TraceStep(**step) for step in item["trace"])
                item["taint_kinds"] = tuple(item["taint_kinds"])
                f = Finding(**item)
                if (f.rule not in {"DC211", "DC212", "DC213", "DC214"}
                        or f.category != "security" or f.severity not in {"high", "medium"}
                        or f.path not in paths or type(f.line) is not int or f.line < 1
                        or not all(isinstance(v, str) for v in (f.message, f.recommendation, f.confidence, *f.taint_kinds))
                        or any(s.path not in paths or type(s.line) is not int or s.line < 1
                               or not isinstance(s.label, str) for s in f.trace)):
                    return None
                results.append(f)
            self.hit = True
            return results
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return None

    @staticmethod
    def checksum(items):
        return hashlib.sha256(json.dumps(items, ensure_ascii=True, sort_keys=True).encode()).hexdigest()

    def save(self, key, findings):
        items = [asdict(f) for f in findings]
        data = json.dumps({"key": key, "findings": items, "checksum": self.checksum(items)}, ensure_ascii=True).encode()
        if len(data) > MAX_BYTES:
            return
        name = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as file:
                name = file.name
                file.write(data)
            os.replace(name, self.path)
        except OSError:
            pass  # Cache failure must not change scan results.
        finally:
            if name is not None and os.path.exists(name):
                try:
                    os.unlink(name)
                except OSError:
                    pass
