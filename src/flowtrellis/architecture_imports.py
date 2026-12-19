"""Conservative project-local import resolution with optional site provenance."""
import ast
from dataclasses import asdict, dataclass


@dataclass(frozen=True, order=True)
class ImportOrigin:
    column_byte: int
    kind: str
    relative_level: int = 0
    base_module: str = ""
    member: str = ""


def targets(node, package, names, source_name, with_evidence):
    """Emit the preview's existing candidate targets and why each was retained."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name in names:
                yield alias.name, ImportOrigin(node.col_offset + 1, "import-module") if with_evidence else None
        return

    base = node.module or ""
    if node.level:
        if node.level > len(package):
            return
        base = ".".join([*package[:len(package) + 1 - node.level], *([base] if base else [])])
    children = {f"{base}.{item.name}": item.name for item in node.names}
    matched = children.keys() & names
    # Keep the explicit base even if a child matches. The runtime can bind
    # an existing attribute rather than importing a same-named child module.
    # In 'from . import x', the implicit anchor is not an import of self.
    include_base = node.module or (base != source_name and (children.keys() - matched))
    if include_base and base in names:
        kind = "from-base" if node.module else "from-relative-anchor"
        origin = ImportOrigin(node.col_offset + 1, kind, node.level, base) if with_evidence else None
        yield base, origin
    for target in matched:
        origin = (ImportOrigin(node.col_offset + 1, "from-child-candidate", node.level, base, children[target])
                  if with_evidence else None)
        yield target, origin


def import_evidence(entries, origins):
    """Attach sorted provenance to existing edge indexes without changing edges."""
    result = []
    for index, key in enumerate(entries):
        reasons = sorted(origins[key])
        candidate_only = all(reason.kind == "from-child-candidate" for reason in reasons)
        result.append({"edge_index": index, "basis": "child-candidate-only" if candidate_only else "direct-or-base",
                       "origins": [asdict(reason) for reason in reasons]})
    return result
