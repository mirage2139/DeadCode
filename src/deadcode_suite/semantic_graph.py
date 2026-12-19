"""Correlate independent evidence; a missing edge never proves unreachability."""


def correlate_calls(report, graph):
    summaries = {row["function"]: row for row in report["functions"]}
    graph_pairs = {(edge.caller, edge.callee) for edge in graph.edges}
    observed = {}
    for call in report["observed_calls"]:
        observed.setdefault((call["caller"], call["callee"]), set()).add(call["line"])
    edges = []
    for edge in sorted(graph.edges):
        pair = (edge.caller, edge.callee)
        summary = summaries.get(edge.callee, {})
        item = {"caller": edge.caller, "callee": edge.callee, "kind": edge.kind,
                "semantic_lines": sorted(observed.get(pair, ())),
                "callee_return_types": summary.get("return_types")}
        if "awaited_return_types" in summary:
            item["callee_awaited_types"] = summary["awaited_return_types"]
        edges.append(item)
    return {
        "edges": edges,
        "graph_edges": len(graph.edges),
        "semantic_pairs": len(observed),
        "corroborated_pairs": len(graph_pairs & observed.keys()),
        "semantic_only": [{"caller": a, "callee": b, "lines": sorted(observed[a, b])}
                          for a, b in sorted(observed.keys() - graph_pairs)],
        "graph_errors": len(graph.errors),
        "semantic_limited": report["budget_exhausted"],
        "note": "May-call evidence only; not a termination, reachability or security proof.",
    }
