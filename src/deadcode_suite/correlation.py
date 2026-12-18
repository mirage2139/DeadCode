"""Conservative location-based presentation grouping, not vulnerability deduplication."""
from .severity import SEVERITIES


def family(item):
    if item.rule in {"DC204", "DC209"}:
        return "legacy hashing"
    if item.rule in {"DC205", "DC210"}:
        return "exception handler"
    if item.rule == "DC201" or (item.rule == "DC211" and "dynamic execution" in item.message):
        return "dynamic execution"
    if item.rule == "DC202" or (item.rule == "DC211" and "shell execution" in item.message):
        return "shell execution"
    if item.rule == "DC203" or (item.rule == "DC211" and "deserialization" in item.message):
        return "deserialization"
    if item.rule in {"DC207", "DC212"}:
        return "SQL execution"
    return None


def correlate(findings):
    groups = {}
    singles = []
    for item in findings:
        kind = family(item)
        if kind is None:
            singles.append((item,))
        else:
            groups.setdefault((item.path, item.line, kind), []).append(item)
    result = singles + [tuple(sorted(items, key=lambda x: (-SEVERITIES.index(x.severity), not bool(x.trace), x.rule)))
                        for items in groups.values()]
    return tuple(sorted(result, key=lambda g: (-SEVERITIES.index(g[0].severity), g[0].path, g[0].line, g[0].rule)))
