"""Layer projections and separate corroboration by closed module-level paths."""
from collections import Counter, deque
from dataclasses import asdict

from deadcode_suite.checks.import_cycles import components, cycle_pairs


def _module_chain(component, owners, graph):
    """Choose one cross-layer edge and close it with a shortest return path."""
    members = set(component)
    crossing = next((source, target) for source in component
                    for target in sorted(graph[source] & members)
                    if owners[source] != owners[target])
    source, target = crossing
    before = {target: None}
    pending = deque([target])
    while pending and source not in before:
        node = pending.popleft()
        for other in sorted(graph[node] & members):
            if other not in before:
                before[other] = node
                pending.append(other)
    if source not in before:
        raise AssertionError("an SCC must contain a return path across its selected edge")
    returned = []
    node = source
    while before[node] is not None:
        returned.append((before[node], node))
        node = before[node]
    return [crossing, *reversed(returned)]


def _corroborating_cycles(groups, owners, edges):
    """One real cross-layer module chain per projected component when available."""
    by_layer = {layer: group for group in groups for layer in group}
    graph = {name: set() for name, owner in owners.items() if owner in by_layer}
    eager = {name: set() for name in graph}
    sites, eager_sites = {}, {}
    for edge in edges:
        source, target = edge.source, edge.target
        if source not in graph or target not in graph or by_layer[owners[source]] != by_layer[owners[target]]:
            continue
        graph[source].add(target)
        sites.setdefault((source, target), edge)
        if edge.phase == "module-scope":
            eager[source].add(target)
            eager_sites.setdefault((source, target), edge)
    sites.update(eager_sites)

    results = {}
    for phase, observed, examples in (
            ("module-scope", eager, eager_sites),
            ("requires-function-local-import", graph, sites),
    ):
        for component in components(observed):
            if len({owners[name] for name in component}) < 2:
                continue
            group = by_layer[owners[component[0]]]
            if group in results:
                continue
            pairs = _module_chain(component, owners, observed)
            results[group] = {
                "status": "observed", "phase": phase,
                "layers": sorted({owners[source] for source, _ in pairs}),
                "witness": [asdict(examples[pair]) for pair in pairs],
            }
    return results


def layer_graph(layers, owners, edges, *, complete):
    """Project located imports onto layers without equating a projection with a module cycle."""
    graph = {layer: set() for layer in layers}
    incoming, sizes = Counter(), Counter(owners.values())
    counts, sites = Counter(), {}
    for edge in edges:
        source, target = owners[edge.source], owners[edge.target]
        if source is None or target is None or source == target:
            continue
        pair = source, target
        if not counts[pair]:
            incoming[target] += 1
            graph[source].add(target)
            sites[pair] = edge
        counts[pair] += 1

    groups = components(graph)
    confirmed = _corroborating_cycles(groups, owners, edges) if groups else {}
    cycles = []
    for group in groups:
        module_cycle = confirmed.get(group)
        if module_cycle is None:
            module_cycle = {"status": "not-observed" if complete else "incomplete",
                            "phase": None, "layers": [], "witness": []}
        cycles.append({"layers": list(group),
                       "witness": [asdict(sites[pair]) for pair in cycle_pairs(group, graph)],
                       "module_cycle": module_cycle})
    return {
        "unassigned_modules": sizes[None],
        "layers": [{"name": name, "modules": sizes[name], "fan_in": incoming[name],
                    "fan_out": len(graph[name])} for name in layers],
        "dependencies": [{"source": a, "target": b, "import_sites": counts[a, b],
                          "example": asdict(sites[a, b])} for a, b in sorted(counts)],
        "cycles": cycles,
    }
