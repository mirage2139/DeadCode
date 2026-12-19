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


def correlate_heap(scalar, objects):
    """Align root summaries without promoting a narrower result to a proof."""
    scalar_rows = {r["function"]: r for r in scalar["functions"]}
    heap_rows = {r["function"]: r for r in objects["functions"]}
    rows = []
    for key in sorted(scalar_rows.keys() | heap_rows.keys()):
        scalar_row = scalar_rows.get(key, {})
        heap_row = heap_rows.get(key, {})
        left = scalar_row.get("return_types")
        right = heap_row.get("return_types")
        if left is not None and right is not None:
            relation = "agreement" if left == right else "different"
        elif left is not None:
            relation = "scalar-only"
        elif right is not None:
            relation = "heap-only"
        else:
            relation = "unknown"
        rows.append({"function": key, "scalar_types": left, "heap_types": right,
                     "relation": relation, "return_sites": heap_row.get("return_sites", []),
                     "heap_limit_reasons": heap_row.get("limit_reasons", []),
                     "analyzed_by": [label for label, row in (("scalar", scalar_row), ("heap", heap_row)) if row]})
    return {"functions": rows, "heap_limited": objects["limited"],
            "heap_limit_reasons": objects["limit_reasons"], "heap_steps": objects["steps"]}
