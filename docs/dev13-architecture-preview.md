# Architecture intelligence: opt-in dev13 preview

This experimental read-only view works alongside the existing `architecture`
audit check (DC601). It does not change the default audit's rule scope,
package versions or the dev12 release gates. Native DC601 findings, including
those surfaced by `flowtrellis verify --scope code`, now locate an observed
import in the canonical primary module and carry one located cycle in the
standard finding trace. The rule's schema-1 baseline fingerprint remains
unchanged for the same component, severity and message. A changed-path gate
can use files in the representative trace, not just the primary file.

    flowtrellis architecture-preview . --format json
    flowtrellis architecture-preview . --layers myapp.ui,myapp.domain,myapp.storage
    flowtrellis architecture-preview . --fail-on-cycle module-scope
    flowtrellis architecture-preview . --max-fan-in 20 --max-fan-out 10
    flowtrellis architecture-preview . --root myapp.cli --root myapp.worker

The SDK entry point is
`flowtrellis.architecture.architecture_report(path, layers=(), roots=(), max_fan_in=None, max_fan_out=None, policy_file=None, source_roots=())`.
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
  imports. In the chosen cyclic component, the chain is shortest through its
  first canonical module, with deterministic tie-breaking. It can omit other
  SCC members; it is representative, not a list of all possible cycles.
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

### Repository boundary policy

Commit a TOML file and **explicitly** name it in CI. No policy file is loaded
by default. A relative policy path is relative to the caller's working
directory, not the scan target. For this project's actual engine/product split:

    flowtrellis architecture-preview src --policy benchmarks/policies/flowtrellis.toml
    flowtrellis architecture-preview src --policy benchmarks/policies/flowtrellis.toml --format json

Pass the same path as `policy_file=` to `architecture_report`. Example:

```toml
version = 1
[[forbid]]
id = "domain-cannot-use-database"
source = "clinic.domain"
target = "clinic.db"
mode = "transitive"
phase = "any"
```

Selectors match an exact project module or its dotted descendants, never
a substring. Source and target must not overlap. `mode = "direct"` (default)
only checks one import; `"transitive"` follows local intermediates, even
outside the two selected packages. `phase = "any"` (default) includes lazy
imports; `"module-scope"` excludes function-local imports **at every hop**.
Module-scope is not proof every import executes. Each failed rule yields one
shortest observed path across all matching sources, with a file, line and
phase for each hop. Equal-length choices are deterministic. This is a witness,
not an exhaustive list of paths. Dynamic dependencies, external modules and
implicit initializer edges are not included.

JSON adds `boundary_rules` (empty unless enabled). A row contains the rule,
matched endpoint counts, status (`violation`, `no-observed-path`, or
`not-evaluated`), and the witness. Exit 1 means a configured check failed;
malformed TOML, unknown options, missing endpoints, duplicate rule IDs, or
discovery errors take precedence (exit 2). On incomplete scans, absence of an
observed path is **not** a pass. At most 64 rules and 64 KiB of policy text
are accepted. Input is declarative TOML only; the scanner does not load the
target's Python modules or execute callbacks.

A transitive boundary can permit access through explicitly named adapter
modules using `allow_via`. For example, append
`allow_via = ["clinic.storage_api"]` to the transitive rule above. The rule
reports the shortest path that **does not** pass through any listed gateway.
The check does not stop after seeing a permitted path: an independent
bypass, including a direct import, still fails. Gateway names are exact,
not prefixes (allowing `clinic.storage_api` does not allow
`clinic.storage_api.private`), at most 16 distinct modules, each indexed
unambiguously and outside the rule's source and target. Missing or invalid
gateways fail with exit 2. JSON includes `allow_via` only for rules that
declare it. The exception changes only that rule, never the underlying graph,
layer checks, cycle evidence or reachability.

### Dependencies between layers

`--layers ui,core,storage` adds `layer_graph` to the JSON report. Each
module belongs to its longest matching prefix. Fan-in and fan-out count
distinct other layers. Repeated import sites contribute to site counts only.
Unassigned modules are counted separately and cannot connect two layers.
Each cyclic component includes located import examples. The aggregate
`witness` can join edges from different modules within a layer and does not
imply a closed module chain. `module_cycle` separately locates a closed
cross-layer chain of actual graph edges, if one is observed within assigned
modules of the component. It prefers a chain composed entirely of
module-scope imports; otherwise the phase is `requires-function-local-import`.
Its `layers` may be a strict subset of the aggregate component. A missing
chain is `not-observed` (or `incomplete` on an incomplete scan), not evidence
of runtime absence. A chain through an unassigned module does not
corroborate the aggregate projection. Existing direction checks still
determine the exit status.

The optional wheel-pinned test `test_architecture_layers_sample.py` checks
this distinction on Click 8.4.2. In its unchanged modules, `click.core`
imports `click.decorators` locally at line 1170, and the return edge
is a module-scope import at `decorators.py:8`. The two-module chain is
reported without treating the local import as an import-time edge.

### Public modules inside a protected package

```toml
version = 1
[[forbid]]
id = "domain-uses-public-db-api"
source = "clinic.domain"
target = "clinic.db"
mode = "transitive"
allow_entry = ["clinic.db.api"]
```

The rule permits paths through `clinic.db.api` and reports a shortest bypass,
including imports of `clinic.db.api.internal`. Direct rules also accept
`allow_entry`. Each list must name 1–16 distinct indexed modules inside the
target, including the target itself if desired. A missing entry makes the
rule unevaluable. Transitive rules can also use `allow_via` for outside adapters.
With `from clinic.db import api`, an indexed `clinic.db` initializer can
produce a separate edge. List it explicitly only if it too is public.

### Explicit import directories in a multi-package repository

If the repository contains independent services or packages, name the
directories that Python would put on the import path:

    flowtrellis architecture-preview . --source-root services/api/python --source-root libs/sdk/src --policy boundaries.toml

Use `source_roots=("services/api/python", "libs/sdk/src")` in the SDK. With
no flags the previous root/conventional-`src` behavior is unchanged.
With flags, only the selected directory trees are parsed, names are relative
to the respective import directory, and evidence still points to paths relative
to the repository. Project discovery exclusions remain repository-relative.
Use forward slashes, even on Windows, and `.` for the whole repository as a
literal import root without the `src` heuristic. Up to 32 roots are accepted;
they must be disjoint, existing repository-relative directories without
symlink or junction components. Missing or empty/excluded roots fail with
exit 2, as do syntax errors in scope. JSON adds a sorted `source_roots` list
(empty when using implicit discovery).

Imports can cross source roots. Disjoint portions of a namespace package
can contribute distinct modules. Duplicate module names and descendants
whose names may be masked by a file module or an unrelated regular package
are incomplete evidence, not resolved by inventing a search order.
This is not a model of runtime `sys.path`, package `__path__` mutations,
extension-module imports, editable install hooks or generated files.

Optional independent sample: after installing the project and wheel
versions `packaging==26.4`, `PyYAML==6.0.3`, and `click==8.4.2`, run
`python benchmarks/architecture_external_sample.py`. No target modules are
imported: the sample checks file bytes against installed wheel RECORD digests,
places the Python files in three independent import roots and checks eight
hand-verified expectations. The recorded scope is 56 modules and 295
located import sites, with four positive and four negative controls. In
particular, `yaml.loader` has no direct edge to `yaml.tokens`, but has a
transitive path through `yaml.parser`. The real Click path from
`click._textwrap` to `click._winconsole` is allowed through `click._compat`;
allowing `click._textwrap` does not hide `click.formatting`'s direct import
of `click._compat`. These are sample contracts, not claims about the upstream
projects' own policy or runtime import behaviors.

### Independent Grimp cross-check

The optional differential test reuses [Grimp 3.21's public API](https://grimp.readthedocs.io/en/stable/usage.html)
to scan the same RECORD-checked inputs independently. Install the three pinned
sample wheels above, add `grimp==3.21`, and run:

    python benchmarks/architecture_grimp_sample.py
    python -m unittest discover -s benchmarks -p test_architecture_grimp_sample.py

The worker is isolated from FlowTrellis imports and resolves only prepared copies
of the three top-level sample packages. It checks that none of the sample
modules were loaded into Python, and disables Grimp's disk cache. Both tools'
module names, unique directed import pairs and line-level import sites are
compared. For the shared all-phase rule scope, the harness also compares
shortest forbidden chain lengths, with approved gateways removed from the
reference graph so the upstream traversal checks for unapproved paths. Equal
length alternatives need not be the same path. Grimp does not expose
FlowTrellis' per-site import phase, so the phase-restricted rule is explicitly
excluded from this differential and remains covered by the hand-verified sample.

On the pinned sample, the tools agree on 56 modules, 144 unique import pairs,
295 located sites and seven shared-scope boundary controls. The harness
preserves differences and returns a nonzero exit if either tool disagrees.
These results do not imply general parity on other projects. This opt-in
benchmark imports Grimp directly; no Grimp code is vendored and FlowTrellis
does not depend on it at runtime. Grimp is authored by David Seddon and
distributed under the [BSD 2-Clause license at the release commit](https://github.com/python-grimp/grimp/blob/058037822cd84a2a2ea0cd1fe611348263c30121/LICENSE).

### Runtime-oriented view of type-checking imports

By default architecture preview includes all observed imports, including
imports inside a type-checking guard. To avoid counting these as runtime
dependencies in a cycle or policy check, opt in explicitly:

    flowtrellis architecture-preview . --exclude-type-checking-imports --policy boundaries.toml

The SDK keyword is `exclude_type_checking_imports=True`. The filtered graph
omits supported branches guarded by the standard library's
[`typing.TYPE_CHECKING`](https://docs.python.org/3/library/typing.html#typing.TYPE_CHECKING).
The report retains each omitted local import in `excluded_type_checking_imports`,
including its file, import line, phase and guard line. Boundaries, coupling,
cycles and reachability all use the same filtered graph. The original
unfiltered graph and schema-1 output are unchanged without the flag.
An import repeated outside the guard remains in the graph.

FlowTrellis recognizes a top-level `if` after a direct `from typing import
TYPE_CHECKING` or `import typing`, including aliases, and the unreachable
`else` of a simple `if not` of the same symbol. It does not infer a type-only
guard from an unknown boolean, an ambiguous or rebound alias, a wildcard
import, a local `typing` module, or an arbitrary expression. Obvious stores
or deletions of a `TYPE_CHECKING` attribute and literal `setattr`/`delattr`
calls targeting that name disable filtering across the analyzed sources.
Nested guards, other dynamic rebinding, unknown import hooks and general
runtime conditions are outside this approximation. An unreachable candidate in a filtered graph
is no more a dead-code proof than in an unfiltered graph.

Compare the opt-in behavior with the established Grimp reference using the
same pinned external sample:

    python benchmarks/architecture_grimp_sample.py --exclude-type-checking-imports

On this sample both tools retained 56 modules, 139 import pairs and 272
line-level sites after removing 23 matched type-checking sites. Seven
shared-scope path controls still agreed. This is measured agreement on
the sample, not a claim of identical guard-recognition rules in all code.

### Real split-namespace reference

An optional second benchmark uses Matplotlib 3.10.8's actual
[`mpl_toolkits` implicit namespace](https://matplotlib.org/3.10.8/api/prev_api_changes/api_changes_3.8.0.html)
and the existing Grimp 3.21 reference. With both wheels available locally:

    python benchmarks/architecture_namespace_sample.py
    python -m unittest discover -s benchmarks -p 'test_architecture*.py'

The benchmark verifies the installed wheel RECORD for each selected Python
file, then places the unchanged `axes_grid1` and `axisartist` production
portions (not their tests) in two different import roots. The reference
worker only makes a metadata-only parent with those prepared namespace
paths. It checks that neither portion's initializer nor any member module
was imported; a regular parent is rejected. This is a representative split
layout using real source, not a claim that upstream Matplotlib ships the two
portions in distinct wheels. No upstream source is redistributed in this
repository. See [Matplotlib's license](https://matplotlib.org/3.10.8/devel/license.html)
and [Grimp's namespace documentation](https://grimp.readthedocs.io/en/stable/usage.html).

Both tools identify 19 modules, 33 shared directed import pairs and 34
shared located sites; seven independent direct, transitive, gateway, public-entry and
absence controls match. The JSON preserves one known difference:
`axisartist/axislines.py:48` names both `mpl_toolkits.axes_grid1` and its
child `mpl_axes` in a from-import. FlowTrellis retains the explicit package
base as an additional possible edge; Grimp retains only the child here.
The benchmark passes only the recorded difference, not arbitrary divergence,
and reports `exact_match: false`. These are static dependency observations,
not runtime reachability proof or general parity across namespaces.

### Why a from-import produced multiple edges

Use `flowtrellis architecture-preview . --import-evidence --format json` or
`architecture_report(path, include_import_evidence=True)` to explain the
origin of each observed local import site. This adds an `import_evidence`
section without changing graph edges, policy outcomes, completeness or
native audit baselines. Its zero-based `edge_index` values point to the
corresponding row in `edges` (or to `excluded_type_checking_imports` when
the type-only filter is also on). Origins contain the one-based UTF-8 byte
column of the import statement, its relative-import level, a resolved base
when applicable, and the imported member for a possible child module.

An explicit `from package import child` can retain both the named base
(`from-base`) and a matching indexed child (`from-child-candidate`).
[Python first checks for a package attribute before trying a same-named
submodule](https://docs.python.org/3/reference/simple_stmts.html#the-import-statement).
The latter is therefore a candidate, not established runtime binding.
`from . import value` can instead retain the inferred package anchor,
when the imported member is not an indexed child; this displays as
`from-relative-anchor`. A plain `import package.child` displays as
`import-module`. A site with only child-candidate origins reports
`basis: "child-candidate-only"`. Multiple statements on one line can
contribute to one existing site; any non-candidate origin makes that site's
basis `direct-or-base`. Neither basis claims a statement executes or proves
which runtime object is bound. Policies still deliberately use the same
conservative graph.

For the Matplotlib sample above, the two distinct origins at
`axisartist/axislines.py:48` explain exactly why FlowTrellis retains the
additional explicit base while Grimp reports the child. The separate
wheel-pinned benchmark test checks both evidence labels against that site.
