# 0.1.0.dev9 — Interprocedural Intelligence Update

## Model and boundaries

* CFG expands context managers left-to-right and exits right-to-left for normal,
  return, raise, break and continue paths. Exception suppression is conservatively
  possible; exact __exit__ truthiness and exception types are not inferred.
  Entry/exit calls are modeled in the graph for known project classes. Taint
  binds the result of modeled __enter__/__aenter__; closing/aclosing bind their
  wrapped reference. Unknown managers propagate possible value taint but do not
  pretend the entered object has the manager's type. Exit-side heap effects,
  contextlib generator managers and exception suppression predicates are not
  analyzed precisely.
* The call graph performs a finite may-type iteration (16-round budget) over
  allocation sites, argument bindings, return summaries and class-wide field
  joins. Explicit project class annotations, including simple string forward
  references, add subtype hints. Type joins are context-insensitive; field
  joins may overapproximate across instances. Whole-program entry points,
  external types, overload resolution, generic/union annotations, descriptor
  protocols and arbitrary dynamic dispatch are not guaranteed. Budget
  exhaustion is reported as incomplete.
* Taint summaries specialize a bounded immediate call for known argument
  object types and callbacks, retaining symbolic parameter substitution.
  They propagate selected receiver heap references and model async methods.
  Specialization is limited to one context level; async execution ordering,
  scheduling, coroutine lifetimes and implicit flows are not modeled.
* Direct uniquely named nested functions and simple undecorated nested classes
  are indexed, without general closure-cell/nonlocal or nested base resolution.
  Dynamic class creation, shadowing across complex lexical paths and decorator
  effects remain limitations. No program is imported or executed.
* The old profile default (code/security/architecture) stays for compatibility.
  Both CLI audit/scan/profile accept `--checks all` or comma-separated names.
  SDK profile_project accepts checks and environment; JSON and terminal
  output declare scope. Only compare counts for matching check configuration.

## Broken Shop

Windows dev8 baseline supplied by maintainer: TP36 FP0 FN1, 12/12 controls,
2/7 graph edges, audit68/profile62. Local dev9: TP37 FP0 FN0, 12/12 controls,
7/7 graph edges. Ground truth was not changed. Default local audit68/profile63;
with identical all-check/active environment selection both report 68.
These results are for annotated synthetic rule locations and selected edges,
not estimates of production accuracy or exploitability.

Independent tests exercise parameterized vs dynamic SQL, async context
entry/exit calls, terminating control flow, factories/field aliases, typed
argument specialization with safe call contexts, annotation polymorphism,
nested declarations, and shared profile selection.

## Local performance comparison

Same Python 3.12 environment and identical source snapshots, three timing-only
profile runs (median), legacy three-check scope. Graph was timed once separately.
No errors in these measurements. Values are milliseconds; not a controlled
hardware benchmark and no universal throughput claim.

| Target | Files | Profile dev8 | Profile dev9 | Graph dev8 | Graph dev9 | Graph edges dev8 → dev9 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Broken Shop | 16 | 45.20 | 62.25 | 20.00 | 57.38 | 36 → 66 |
| DeadCode dev8 source snapshot | 31 | 2671.36 | 3072.83 | 270.65 | 1212.31 | 201 → 261 |
| installed packaging source | 22 | 913.09 | 947.93 | 388.49 | 1067.69 | 252 → 256 |
| installed wheel source | 15 | 152.76 | 293.34 | 71.07 | 110.26 | 41 → 41 |

Extra edges are candidates, not independently labeled correctness claims.
The iterative graph and specialized taint evaluation impose measurable overhead;
a dependency-driven graph worklist and summary reuse remain priorities.
No large external repository checkout or Windows timing was available for
this comparison. The CI matrix covers Windows/Linux/macOS and Python 3.11–3.14,
but its remote status is independent of these local results.
