"""Bounded process-local cache; never loads serialized ASTs or indexes from disk."""
from collections import OrderedDict
import hashlib
import ast


class ScanCache:
    def __init__(self, max_files=256, max_text_bytes=32 * 1024 * 1024):
        if max_files < 1 or max_text_bytes < 1:
            raise ValueError("cache limits must be positive")
        self.max_files, self.max_text_bytes = max_files, max_text_bytes
        self.entries = OrderedDict()
        self.bytes = 0
        self.hits = self.misses = self.evictions = 0

    def begin(self):
        self.hits = self.misses = self.evictions = 0

    def source(self, root, path, text):
        from .discovery import Source
        encoded = text.encode("utf-8", "surrogatepass")
        digest = hashlib.sha256(encoded).digest()
        key = (str(root), path)
        previous = self.entries.pop(key, None)
        if previous is not None:
            self.bytes -= previous[2]
            if previous[0] == digest and previous[1].text == text:
                self.entries[key] = previous
                self.bytes += previous[2]
                self.hits += 1
                return previous[1]
        self.misses += 1
        source = Source(path, ast.parse(text, filename=path), text)
        size = len(encoded)
        if size <= self.max_text_bytes:
            self.entries[key] = (digest, source, size)
            self.bytes += size
            while len(self.entries) > self.max_files or self.bytes > self.max_text_bytes:
                _, (_, _, removed) = self.entries.popitem(last=False)
                self.bytes -= removed
                self.evictions += 1
        return source

    def prune(self, root, paths):
        for key in list(self.entries):
            if key[0] == str(root) and key[1] not in paths:
                self.bytes -= self.entries.pop(key)[2]

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "evictions": self.evictions,
                "entries": len(self.entries), "text_bytes": self.bytes}
