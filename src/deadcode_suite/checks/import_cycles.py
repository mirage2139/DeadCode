"""Deterministic, iterative cycle evidence shared by import reports."""
from collections import deque


def components(graph):
    """Return canonical cyclic SCCs, including explicit self-loops."""
    reverse = {name: set() for name in graph}
    for source, targets in graph.items():
        for target in targets:
            reverse[target].add(source)
    order, seen = [], set()
    for start in graph:
        if start in seen:
            continue
        pending = [(start, False)]
        while pending:
            name, finished = pending.pop()
            if finished:
                order.append(name)
            elif name not in seen:
                seen.add(name)
                pending.append((name, True))
                pending.extend((other, False) for other in graph[name] if other not in seen)
    seen.clear()
    result = []
    for start in reversed(order):
        if start in seen:
            continue
        members, pending = [], [start]
        seen.add(start)
        while pending:
            name = pending.pop()
            members.append(name)
            for other in reverse[name]:
                if other not in seen:
                    seen.add(other)
                    pending.append(other)
        if len(members) > 1 or start in graph[start]:
            result.append(tuple(sorted(members)))
    return sorted(result)


def component_index(graph):
    return {name: component for component in components(graph) for name in component}


def cycle_pairs(component, graph):
    """Shortest simple closed chain through the first canonical component member.

    A multi-module component gets a multi-module witness even if its anchor
    also imports itself. Sorted breadth-first traversal breaks ties.
    """
    start = component[0]
    if len(component) == 1:
        return [(start, start)]
    members = set(component)
    predecessors = {start: None}
    pending = deque([start])
    while pending:
        source = pending.popleft()
        if source != start and start in graph[source]:
            path = [(source, start)]
            while source != start:
                before = predecessors[source]
                path.append((before, source))
                source = before
            return list(reversed(path))
        for target in sorted(graph[source] & members):
            if target not in predecessors:
                predecessors[target] = source
                pending.append(target)
    raise AssertionError("a strongly connected component must contain a cycle")
