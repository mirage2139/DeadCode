# dev12 work in progress: semantic preview

The package remains **0.1.0.dev11**. This incremental, opt-in implementation
does not satisfy the dev12 release criteria.

```sh
deadcode-suite semantic . --format json
python benchmarks/semantic_preview.py --strict
```

SDK: `Analyzer(root).semantic(budget=5000, depth=8)` returns a report and
discovery errors. Report rows give top-level function names and possible
return type names, or null (unknown). Literal values never appear in reports.
The CLI returns 2 on discovery errors or exhausted evaluation/recursion limits.

The finite abstract domain tracks bounded scalar literals and type unions.
It preserves separate branch continuations within its budget, joins results, prunes known conditions, narrows singleton identity checks,
models a restricted set of integer/string operations and short-circuit
expressions, and memoizes bounded argument-sensitive calls. Direct imports
and unambiguous aliases use the existing lexical resolver. Only constant
defaults are evaluated. There is no execution, import or inspection of the
target runtime. This is a conservative approximation *within the modeled
subset*, not a proof of types for arbitrary Python.

Limitations: mutable global state, monkey-patching, side effects, arbitrary
aliases, methods and descriptors are not modeled. Decorated functions,
unknown calls, unsupported statements (including loops, try blocks and
nested functions), dynamic imports, varargs and recursion can produce unknown
results. Exception reachability and runtime effects are not guaranteed.
Annotations are not treated as runtime proofs. The preview does not suppress
existing security findings and is not currently connected to taint flow.
The budget flag includes both depth and step limits.

The 13 manually labeled cases in Broken Shop are separate from the existing
security score; three are explicit unknown controls. They are small
self-authored fixtures, not a third-party benchmark. The existing competitive
corpus remains a separate frozen code/security regression comparison, not
a semantic-engine accuracy test.

Release gate remains unchanged: 300+ tests, 300+ independently labeled semantic
scenarios, no dev11 regression, complete Bandit representative coverage,
external benchmark comparison, real projects including fin, measured resource
usage and fully passing CI. The preview is not a dev12 release.

Optional tool comparisons:

- `benchmarks/competitive/results-dev12-tools-preview.json` records successful
  runs of DeadCode, Bandit, Pylint, Pyright and Semgrep on the existing frozen
  code/security corpus; this is not a semantic comparison.
- `python benchmarks/semantic_typecheck.py` runs nine static reveal probes
  through Mypy and Pyright. Raw results are in
  `benchmarks/competitive/semantic-typecheck-dev12-preview.json`. Mypy emitted
  Any for these unannotated return values; Pyright retained literals and
  reported Unknown in one correlated branch. Both emitted other diagnostics;
  the different type systems are not scored as a product ranking.
- A local resource measurement (Python 3.12, tracemalloc enabled, budget 50000):
  self source: 112 candidate functions, 5 known summaries, a depth/recursion
  limit reached, no discovery errors, 548 ms and 16.27 MiB peak Python
  allocations; Broken Shop: 56 candidates, 16 known summaries, no limit or
  discovery errors, 42 ms and 2.83 MiB. These are single-run exploratory
  measurements, not process RSS or stable performance guarantees.

The low known-summary coverage on self source and the remaining semantic
limitations are explicit reasons not to raise the version yet.

## Second increment: Pyright reference

The [Pyright reference gate](pyright-parity.md) adds 389 generated, rule-labelled
scenarios across 15 families; all native labels match. Unit suite: 666 passing
tests, of which 389 are named matrix cases. The scope differs from general
type checking and full semantic parity is not claimed.

The newer domain supports finite immutable tuple shapes, selected numeric
operators, bounded direct finite loops, builtin name shadowing, and async
function call versus awaited type. Generator classification does not infer
yielded item types. Unknown inputs, recursion/depth limits, mutation, exceptions,
dynamic dispatch and arbitrary callable behavior remain important limitations.
The numeric criteria are reached; the full dev12 functional gate remains open.


CLI limits are configurable without changing the audit default:

```sh
deadcode-suite semantic . --semantic-budget 100000 --semantic-depth 12 --format json
```

The report exposes `limit_reasons` (step-budget, call-depth, recursive-context,
python-recursion or loop-iterations). The historical `budget_exhausted` boolean
is preserved and still means a limit prevented complete exploration. Recursion
is not treated as successful coverage.


## Third increment: recursive summaries and graph evidence

The finite abstract domain now includes an internal bottom value representing
no normal result in the current approximation (not the same as unknown).
Recursive re-entry seeds from this value and iterates growing contextual
summaries. A reverse dependency worklist invalidates contextual callers rather
than rescanning independent functions. A limit is retained for unresolved
bottom/unknown cycles, exhausted step/depth budgets, and unsteady results after
eight rounds. This does not prove termination.

Plain project classes without custom constructors, decorators, special methods,
or explicit modeled attribute mutation reuse the existing C3 MRO index.
Direct no-argument construction, exact receiver union, inherited/overridden
methods, and context-aware self dispatch are supported. External bases and
unmodeled mutation remain excluded. Dynamic monkey patching is not modeled.

```sh
deadcode-suite semantic . --semantic-graph --format json
```

This opt-in path correlates semantic call observations accumulated during
abstract exploration with static may-call graph pairs and attaches callee
summaries. Neither missing edges nor unknown types suppress security findings.
This is evidence integration, not a fully unified CFG/SSA/taint engine.

The matrix now has 397 cases over 17 families, including four recursive and
four nominal-dispatch probes. Native matched all 397; Pyright matched 383
under the existing normalization, with three missing observations retained as
differences. The entire suite has 701 passing tests. The release version
remains dev11 pending functional completion.


## Heap paths and independent corroboration

The bounded object preview now transfers heap and local-variable state over
the existing statement CFG instead of enumerating lists of statements. It
explores feasible branches for supported identity tests, simple while loops,
break/continue/else, and direct interprocedural calls. Each uncertain branch
is explored with its own local state; alias sets and heap fields are joined at
returns. No code in the target is imported or called.

```sh
flowtrellis objects . --object-flow --format json
flowtrellis semantic . --semantic-objects --format json
```

The Python SDK equivalents are `Analyzer(path).objects(include_flow=True)`
and `Analyzer(path).semantic(include_objects=True)`. The first opt-in report
contains observed CFG edges, **not** proof that missing edges are impossible.
The second compares function return-type evidence from the separate scalar
and heap analyses: agreement, disagreement, only one answer, or unknown.
Incomplete analysis is reported; neither preview suppresses audit findings.
Interprocedural correlation is not a shared recursive heap/taint fixed point.
Exceptions, descriptors, generators, and dynamic dispatch are not fully modeled.

An independent offline sample uses the unchanged CPython v3.12.0
`Lib/colorsys.py` module, checked against its expected SHA-256 before parsing.
For six documented public conversions with valid inputs, native object inference
and pinned Astroid 4.4.1 both match all six expected return types. Tracking
remainders modulo a positive integer up to 32 eliminates the spurious implicit
None for `hsv_to_rgb` after all six values have returned. This small
sample is not overall parity. With the optional pinned Astroid installed:

```sh
python benchmarks/astroid_cpython_sample.py /path/to/cpython/Lib/colorsys.py --strict
```

Strict mode checks for changes to the committed measurements.
The CI comparison fetches only the pinned file and its
parent paths; normal scans and packaged CLI commands make no such request.


## Finite object loops and local function forwarding

The heap CFG now models `for` over a precise tuple, a bounded literal string
or byte string, and a directly-called unshadowed builtin `range`. The bound is
32 items; the step/branch/call limits also apply. The iterator expression is
analyzed once per entry, while values written by modeled functions are carried
through each iteration and the normal, continue, break, or else edges. A mutable
or unknown iterator stays opaque rather than being frozen into an incorrect
snapshot.

Direct plain project functions and unambiguous imports can be stored in a local
variable or passed to another modeled function. Calling that known alias carries
the same abstract receiver and effects back to the caller. Unknown, decorated,
or ambiguously resolved callables remain opaque; this is not support for
arbitrary closures, monkey patching, or a recursive heap fixed point. Static
results remain evidence, never authority to suppress findings.

On the same Git-blob-verified Python snapshot of fin (191 files at
`f75a94e3caa6d4666937061bc7d722b6df22d54f`), this increment retained zero
parse errors and reported concrete return types for 46 of 805 indexed functions
(previously 45). Three interleaved local Python 3.12.16 runs per version, with
budget 100,000 and depth 10, had medians of 2.85 s before and 2.77 s after,
roughly 236 MiB peak RSS in both. Branch and call-depth limits were still
observed. These are aggregate smoke results; they do not establish precision
on the private code or verify CI on other platforms.

## Return shapes after opaque iteration

When an otherwise supported loop must be analyzed without knowing its length,
the object preview can follow the normal exhaustion edge after discarding
possibly rebound locals and mutable heap contents. It does not simulate the
unknown loop body or enumerate its per-iteration calls, and an observed
`may-exhaust` edge does not prove termination. Early returns and breaks that it cannot model keep the
result unknown. Plain generator function calls have the outer shape
`generator` without executing the body or inferring the yielded item type.
A proven, unshadowed builtin `tuple` consuming a generator expression has type
`tuple` on normal return, with unknown contents and heap effects.

On all nine hand-labeled top-level functions of the unchanged, digest-pinned
Click and boltons modules, the object preview now matches **6/9** (from 0/9),
with three unknowns and zero concrete disagreements. Astroid 4.4.1 also matches
6/9 on this sample. The three unknowns involve operations on open inputs or
unmodeled method/iterator effects, so annotations alone do not turn them into
proofs. The [external probe](../benchmarks/external_shapes/README.md) reports
synthetic precision controls separately. A reproducibility pass is not the
same as passing `--require-all-native`, which still fails by design.

This does not close the dev12 release gate. In particular, broader framework
coverage and shared recursion across heap and taint analysis remain open.

## Lexical rebinding controls

The scalar preview now uses Python's compiler symbol table to exclude
implicitly bound names from builtin/callable resolution. These bindings
include pattern captures, exception targets and assignment expressions that
bind in the enclosing function. A declared global that another lexical scope
can assign or import is treated as volatile. The preview does not resolve a
normal call through that name to the original definition, even when called
through an alias imported by another analyzed file. The original function
body may still be reported separately. A read-only global declaration and a
nested function changing its own nonlocal variable do not invalidate an
unrelated module binding.

These checks reduce false concrete types; they do not prove that globals
cannot be changed dynamically (for example via external monkey-patching).

Local resource smoke (Python 3.12.16; three interleaved runs, 187 Python files
in the same local fin snapshot): the lexical-scope checks retained all 1,842
indexed functions and the same 1,090 concrete summaries, with zero discovery
errors. Median wall time changed from 7.32 to 8.16 seconds and median peak RSS
from roughly 237 to 240 MiB. Both versions still hit exploration limits; these
numbers are not a complete precision or production benchmark.

## Bounded exception exits in the object CFG

The object preview can follow an explicit raise of a known unshadowed builtin
exception or a proven builtin failure such as division by zero or a missing
precise heap slot. It selects the first matching modeled handler, carries
state from before the failing operation, and follows `else` only after a normal
completion. The closed proof subset deliberately abstains on opaque protected
calls, unmodeled handler classes, exception bindings or re-raises, and
`finally` blocks. It does not execute target handlers or resolve general
framework exception semantics.

## Proven effect-free tail recursion

The object CFG can now cut a repeated self- or mutual-tail-call context
while retaining normal returns and aliases from paths that still exit.
A cut requires statically resolved plain calls, unchanged abstract arguments
at the repeated frame and an effect-free tail corridor. Calls with visible
global rebinding or implicit local shadows remain unknown. A cycle without
normal-return evidence remains incomplete. This does not infer a termination
proof or stabilize the state of a mutable shared heap.

The [CPython recursion benchmark](../benchmarks/external_recursion/README.md)
uses three unmodified 3.12.0 modules. Each analyzer gets two of four positive
cases (outer generator shape), abstains on the other two, and makes no
concrete claims on the two open-input controls. The benchmark is not evidence
that recursive heap effects or their convergence are solved.

## Proven idempotent slot writes in tail cycles

The tail-cycle proof also accepts stores of `None`, `True`, or `False` into
precise, already-existing builtin list/dict slots. The normal interpreter
can perform a first write. The cycle is only cut when every potentially
repeated store is already a no-op on both the entry and repeated heap for
its checked frame. Ambiguous or duplicated parameter aliases, switching
values, unknown keys and opaque effects stay outside that proof. Metamorphic
controls check returned allocation identity and branch-selected mutation.

This is not a general mutable heap fixed point. The proof deliberately
excludes arbitrary values, growing containers and callback effects.

On the 12 Git-blob-verified fin files listed in the committed sample manifest,
five interleaved local Python 3.12.16 runs preserved 22 indexed functions and
four concrete summaries, without parsing errors or exploration limits. Both
wall time (roughly 0.21 s vs 0.17 s) and RSS (23.2 vs 23.4 MiB) stayed inside
the matched smoke threshold. This small, noisy resource sample does not
establish a speedup or a precision result on the whole application.

## Bounded snapshots for cycles with changing stores

For a statically recognized tail corridor, the object preview can compare the
abstract values in at most 32 existing list/dict slots at two occurrences of the
same call context. The intervening writes can change values. The proof checks
the entire affected footprint before cutting; two definite aliases share one
slot identity rather than pretending to be independent objects. A cut does
not add a return edge or assert that the call terminates. The modeled writes
use bounded builtin literals only. An ambiguous reference, unknown key,
unmodeled effect or unmatched snapshot prevents a cut.

Non-singleton literal contents do not prove Python object identity. Separate
finite, first-party runtime oracles compare return types, allocation identities
and final container contents with static evidence. An intentionally divergent
fixture is parsed only, never executed. This is still not a general mutable heap
fixed point or a framework completeness claim.

## Scalar returns through inert cleanup

The scalar preview retains ordinary-return evidence through a `try/finally`
if the final suite consists only of `pass` and literal expressions.
Those do not change a pending exception, the value already computed for a
return, or the branch environment. Effectful cleanup, overriding returns
and exception handlers in this scalar path still produce unknown.

## Rooted reference values in repeated slots

Exact references passed as parameters can also appear in a narrow tail-cycle
slot projection. The comparison uses the tracked object identity rather than
its shape, and verifies that references being overwritten remain rooted by
exact arguments in the oldest activation, including the transient prefix.
Unknown lifetimes or ambiguous references still prevent a cut. This does not
model arbitrary object disposal, user-defined containers or dynamic effects.

The [optional Toolz 1.0.0 corpus](toolz-behavior-benchmark.md) separately
checks open-input abstention and closed cases. Both engines match four of
27 closed cases and abstain on all five open controls. This is diagnostic
evidence of remaining coverage gaps, not general framework parity.

## Object callbacks and captured slots

Both previews recognize a local decorator defined earlier as a unique
one-argument function whose entire body returns that argument. They also
follow calls like `importlib.import_module("plugin").answer()` when the
import binding and local target are unambiguous. The object preview drops
prior heap precision at import time. No target is loaded. Computed module
names, arbitrary decorators, runtime patching and import hooks are outside
this model.

The object analyzer keeps the original receiver of a resolved plain method
when a caller passes it to a helper. An instance field shadows a method of
the same name. The list model also supports indexed `pop` and bounded
`extend` from precise lists and tuples, preserving nested object identities.

Simple nested functions can read current bindings and update captured
attributes or slots on the same CFG path. This covers positional calls,
straight-line assignments to slots and returns using basic expressions.
Escaped closures, calls inside these bodies, decorators, nonlocal rebinding
and unsupported signatures stay opaque. These transfers apply to the
object preview and do not certify taint propagation.

The object CFG dispatches unique builtin `@property` getters through the
class MRO. Unsupported decorators, shadowed property names, setters and
descriptor writes remain unresolved. Fresh generator calls can supply a
bounded sequence of literal or parameter yields to a loop. The analysis
does not replay stored iterators or assume effectful yields are pure.

The separate taint worklist now transfers conditional container aliases,
weak append effects through recursive summaries, and elements from list
extension and removal. Unknown list positions can include other elements.
FastAPI models cover annotated router assignments and ordinary string or
bytes parameters on recognized routes. Dependency factories do not become
implicit request sources. This is static syntax evidence only.
