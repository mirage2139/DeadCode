"""Explicit declarative dependency boundaries for the local import preview."""
from __future__ import annotations

import os
import re
import stat
import tomllib
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path


MAX_BYTES = 64 * 1024
MAX_RULES = 64
MAX_GATEWAYS = 16


@dataclass(frozen=True)
class Boundary:
    id: str
    source: str
    target: str
    mode: str
    phase: str
    allow_via: tuple[str, ...] = ()
    allow_entry: tuple[str, ...] = ()


def _prefix(value):
    return (isinstance(value, str) and 1 <= len(value) <= 256
            and all(part.isidentifier() for part in value.split(".")))


def _matches(name, prefix):
    return name == prefix or name.startswith(prefix + ".")


def read_boundaries(path: str | Path) -> tuple[Boundary, ...]:
    """Parse only the file explicitly named by the caller; never discover policies."""
    path = Path(path)
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("boundary policy must be a regular non-symlink file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("boundary policy must be a regular file")
            raw = stream.read(MAX_BYTES + 1)
    except OSError as exc:
        raise ValueError("could not read boundary policy file") from exc
    if len(raw) > MAX_BYTES:
        raise ValueError("boundary policy exceeds 64 KiB")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid UTF-8 TOML boundary policy") from exc
    if (set(data) != {"version", "forbid"} or type(data["version"]) is not int
            or data["version"] != 1):
        raise ValueError("boundary policy requires version = 1 and [[forbid]] rules")
    specs = data["forbid"]
    if not isinstance(specs, list) or not 1 <= len(specs) <= MAX_RULES:
        raise ValueError("boundary policy requires between 1 and 64 rules")
    rules = {}
    for spec in specs:
        if (not isinstance(spec, dict) or set(spec) - {"id", "source", "target", "mode", "phase",
                                                       "allow_via", "allow_entry"}
                or not {"id", "source", "target"} <= set(spec)):
            raise ValueError("invalid or missing boundary rule keys")
        options = {}
        for field in ("allow_via", "allow_entry"):
            if field in spec:
                names = spec[field]
                if (not isinstance(names, list) or not 1 <= len(names) <= MAX_GATEWAYS
                        or not all(_prefix(name) for name in names) or len(set(names)) != len(names)):
                    raise ValueError(f"{field} requires 1 to 16 distinct exact dotted module names")
                options[field] = tuple(sorted(names))
        rule = Boundary(**{"mode": "direct", "phase": "any", **spec, **options})
        if not isinstance(rule.id, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", rule.id):
            raise ValueError("invalid boundary rule id")
        if rule.id in rules:
            raise ValueError("duplicate boundary rule id")
        if not (_prefix(rule.source) and _prefix(rule.target)):
            raise ValueError("boundary source and target must be dotted module prefixes")
        if _matches(rule.source, rule.target) or _matches(rule.target, rule.source):
            raise ValueError("boundary source and target must not overlap")
        if rule.mode not in ("direct", "transitive") or rule.phase not in ("any", "module-scope"):
            raise ValueError("unknown boundary mode or phase")
        if rule.allow_via and rule.mode != "transitive":
            raise ValueError("allow_via requires transitive mode")
        if any(not _matches(entry, rule.target) for entry in rule.allow_entry):
            raise ValueError("allow_entry modules must be within the target")
        if any(_matches(gate, endpoint) for gate in rule.allow_via for endpoint in (rule.source, rule.target)):
            raise ValueError("an allow_via gateway cannot also be a source or target")
        rules[rule.id] = rule
    return tuple(rules[k] for k in sorted(rules))


def _witness(roots, targets, neighbors, sites, transitive, gateways=()):
    """One deterministic shortest path in the graph without allowed gateways."""
    before = dict.fromkeys(roots)
    blocked = frozenset(gateways)
    pending = deque(roots)
    while pending:
        source = pending.popleft()
        for target in neighbors[source]:
            if target in before or target in blocked:
                continue
            before[target] = source
            if target in targets:
                path = []
                while (source := before[target]) is not None:
                    path.append(asdict(sites[source, target]))
                    target = source
                return path[::-1]
            if transitive:
                pending.append(target)
    return []


def check_boundaries(rules, graph, module_scope, sites, eager_sites):
    errors, rows = [], []
    if not rules:
        return rows, errors
    # Sorting once makes equally short alternatives independent of file and hash order.
    neighbors = {"any": {n: sorted(v) for n, v in graph.items()},
                 "module-scope": {n: sorted(v) for n, v in module_scope.items()}}
    for rule in rules:
        sources = sorted(n for n in graph if _matches(n, rule.source))
        targets = {n for n in graph if _matches(n, rule.target)}
        missing_gateways = sorted(set(rule.allow_via) - graph.keys())
        missing_entries = sorted(set(rule.allow_entry) - targets)
        if not sources or not targets or missing_gateways or missing_entries:
            for field, matches in (("source", sources), ("target", targets)):
                if not matches:
                    errors.append(f"boundary {rule.id}: no indexed modules match {field}: {getattr(rule, field)}")
            for gate in missing_gateways:
                errors.append(f"boundary {rule.id}: allow_via gateway is not an unambiguous indexed module: {gate}")
            for entry in missing_entries:
                errors.append(f"boundary {rule.id}: allow_entry module is not unambiguously indexed: {entry}")
            witness, status = [], "not-evaluated"
        else:
            witness = _witness(sources, targets, neighbors[rule.phase],
                               eager_sites if rule.phase == "module-scope" else sites,
                               rule.mode == "transitive", rule.allow_via + rule.allow_entry)
            status = "violation" if witness else "no-observed-path"
        row = asdict(rule)
        # Keep schema-1 output unchanged for existing rules without a gateway.
        for field in ("allow_via", "allow_entry"):
            if names := row.pop(field):
                row[field] = list(names)
        rows.append({**row, "source_modules": len(sources), "target_modules": len(targets),
                     "status": status, "witness": witness})
    return rows, errors
