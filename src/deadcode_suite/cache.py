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


def snapshot(sources):
    """Exact source identity, independent of discovery order."""
    return tuple(sorted((s.path, hashlib.sha256(s.text.encode("utf-8", "surrogatepass")).digest()) for s in sources))


def components(sources):
    """Conservative package/import components for process-local summary reuse.

    Join all modules in a top-level namespace, explicit imports (including
    local imports), and name references to project roots. Namespace additions
    and deletions invalidate every component. No runtime imports are performed.
    """
    from .resolution import module_name, import_base
    names = {s.path: module_name(s.path) for s in sources}
    roots = {n.split(".")[0] for n in names.values() if n}
    parent = {r: r for r in roots}
    def find(root):
        while parent[root] != root:
            parent[root] = parent[parent[root]]
            root = parent[root]
        return root
    def union(a, b):
        if a in parent and b in parent:
            parent[find(b)] = find(a)
    for source in sources:
        name = names[source.path]
        if not name:
            continue
        root = name.split(".")[0]
        for node in source.nodes:
            if isinstance(node, ast.Import):
                for item in node.names:
                    union(root, item.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                union(root, import_base(name, source, node).split(".")[0])
            elif isinstance(node, ast.Name):
                union(root, node.id)
    groups = {}
    for path, name in names.items():
        key = find(name.split(".")[0]) if name else ("unmapped", path)
        groups.setdefault(key, []).append(path)
    namespace = tuple(sorted(names.items()))
    hashes = dict(snapshot(sources))
    return {path: (namespace, tuple((p, hashes[p]) for p in sorted(paths)))
            for paths in groups.values() for path in paths}


class SummaryMemo:
    """Bounded process-local cache of complete symbolic function summaries."""
    def __init__(self, max_functions=4096, max_units=200000):
        if max_functions < 1 or max_units < 1:
            raise ValueError("summary cache limits must be positive")
        self.max_functions = max_functions
        self.max_units = max_units
        self.costs = {}
        self.entries = OrderedDict()
        self.hits = self.misses = 0

    def load(self, functions, partitions):
        self.hits = self.misses = 0
        groups = {}
        for key, graph in functions.items():
            groups.setdefault(partitions[graph.path], set()).add(key)
        result = {}
        for fingerprint, keys in groups.items():
            hit = self.entries.get(fingerprint)
            if hit is not None and hit.keys() == keys:
                result.update(hit)
                self.entries.move_to_end(fingerprint)
                self.hits += len(keys)
            else:
                self.misses += len(keys)
        return result

    def save(self, functions, partitions, summaries, dependencies):
        groups = {}
        for key, graph in functions.items():
            groups.setdefault(partitions[graph.path], {})[key] = summaries[key]
        for fingerprint, values in groups.items():
            # Never reuse a component with observed cross-component dependencies.
            # A complete component is stored atomically; evictions cannot leave
            # a partially seeded fixpoint.
            if any(not dependencies.get(k, set()) <= values.keys() for k in values):
                continue
            def units(summary):
                maps = [summary.returned, *summary.sinks.values(), *summary.fields.values(),
                        *summary.captures.values(), *(v for v, _ in summary.heap.values())]
                return (1 + len(maps) + len(summary.returned_refs) + sum(len(refs) for _, refs in summary.heap.values())
                        + sum(len(trace) + 1 for value in maps for trace in value.values()))
            cost = sum(units(v) for v in values.values())
            if len(values) <= self.max_functions and cost <= self.max_units:
                self.entries[fingerprint] = values
                self.costs[fingerprint] = cost
                self.entries.move_to_end(fingerprint)
        while (sum(len(v) for v in self.entries.values()) > self.max_functions
               or sum(self.costs.values()) > self.max_units):
            key, _ = self.entries.popitem(last=False)
            del self.costs[key]

    def stats(self):
        return {"hits": self.hits, "misses": self.misses,
                "entries": sum(len(v) for v in self.entries.values())}
