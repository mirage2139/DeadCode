# Architecture intelligence: opt-in dev13 preview

This experimental read-only view works alongside the existing `architecture`
audit check (DC601). It does not change default audits, package versions or the
dev12 release gates.

    flowtrellis architecture-preview . --format json
    flowtrellis architecture-preview . --layers myapp.ui,myapp.domain,myapp.storage
    flowtrellis architecture-preview . --fail-on-cycle module-scope

The SDK entry point is `flowtrellis.architecture.architecture_report(path, layers=())`.
It returns the same JSON-compatible dictionary as the CLI: unique local modules,
edges with relative file/line and import phase, cyclic strongly connected
components, ordered layers, violations, unmapped paths and discovery errors.
Modules can import their own or a lower layer (to the right); longest dotted
prefix wins. Unassigned modules and edges with an unassigned endpoint are
visible but not checked. An unmatched configured layer is an error, not a pass.
Violations are direct imports, not transitive dependencies.

Exit 0: no configured gate failed. Exit 1: a layer violation, or a cycle of
the explicitly requested kind (`any` or `module-scope`). Exit 2: invalid input
or incomplete scan; available evidence survives recoverable parse errors. Use
`--format json` for line-level evidence even when the policy passes.

Root and conventional src layouts are supported. Static imports inside
functions (including classes within those functions) are marked function-local.
Class bodies outside functions and conditional imports at module scope are
module-scope, **not** guaranteed runtime imports. A cycle lists the component,
not one invented path through its members; the edge list contains the actual
sites. A true self-import is a cycle. Ambiguous duplicate module names are not
guessed. Non-module filenames are listed separately. Shared discovery respects
project exclusions and never imports the target. Dynamic import calls,
re-exports, external modules and implicit initialization of parent packages
are outside scope. A matching child module in a from-import is a candidate:
runtime attributes can shadow it. A complete report is not proof of no runtime
cycles or no architectural violations.

This preview does not implement full architecture intelligence, advance the
engine version, or release dev13.
