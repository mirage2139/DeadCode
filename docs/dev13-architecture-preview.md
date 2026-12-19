# Architecture intelligence: opt-in dev13 preview

This experimental read-only view works alongside the existing `architecture`
audit check (DC601). It does not change default audits, package versions or the
dev12 release gates.

    flowtrellis architecture-preview . --format json
    flowtrellis architecture-preview . --layers myapp.ui,myapp.domain,myapp.storage
    flowtrellis architecture-preview . --fail-on-cycle module-scope
    flowtrellis architecture-preview . --max-fan-in 20 --max-fan-out 10
    flowtrellis architecture-preview . --root myapp.cli --root myapp.worker

The SDK entry point is
`flowtrellis.architecture.architecture_report(path, layers=(), roots=(), max_fan_in=None, max_fan_out=None)`.
The existing JSON keys and schema version are unchanged; the diagnostic fields
below are additive.

- **Layering**: modules can import their own or a lower layer (to the right).
  The longest dotted prefix wins. Unassigned modules and edges with an
  unassigned endpoint are visible but not checked. An unmatched configured
  layer is an error. Violations are direct, not transitive.
- **Cycle evidence**: each item in `cycle_witnesses` references the zero-based
  index in `cycles` and gives one deterministic, closed chain of actual imports
  with file/line/phase. Where possible the chain uses only module-scope edges,
  even if other members of the larger component are only connected by lazy
  imports. The chain is representative, not a list of all possible cycles.
- **Coupling**: `coupling.modules` counts unique local importers (fan-in) and
  dependencies (fan-out) per module, excluding self-imports. Multiple sites for
  the same pair count once. Both phases count. Each optional maximum gates
  values **strictly greater** than the configured non-negative limit. Without
  a maximum the metric is informational.
- **Reachability**: `reachability` is evaluated only with at least one exact
  root module name and an otherwise complete scan. Roots that were not indexed
  unambiguously are errors. Reachability follows direct edges of both phases
  and includes known enclosing package initializers (only for reachability,
  not graph edges/coupling). Reported candidates are not known to be dead and
  do not fail CI. Plugins, runtime imports and unlisted entry points can reach
  them. Never delete code based on this list alone.

Exit 0: no configured gate failed. Exit 1: a layer violation, a configured
coupling maximum exceeded, or a cycle of an explicitly requested kind
(`any` or `module-scope`). Exit 2: invalid input or incomplete scan;
available evidence survives recoverable parse errors. Text mode shows cycle
evidence and policy failures; use `--format json` for all edges and metrics.

Root and conventional src layouts are supported. Static imports inside
functions (including classes within those functions) are marked function-local.
Class bodies outside functions and conditional imports at module scope are
module-scope, **not** guaranteed runtime imports. A true self-import is a cycle.
Ambiguous duplicate module names are not guessed. Non-module filenames are
listed separately. Shared discovery respects project exclusions and never
imports the target. Dynamic import calls, re-exports, external modules and
runtime import ordering are outside scope. A matching child module in a
from-import is a candidate: runtime attributes can shadow it. A complete
report is not proof of no runtime cycles or no architectural violations.

This preview does not implement full architecture intelligence, advance the
engine version, or release dev13.
