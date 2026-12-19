# 0.1.0.dev10 — Performance & Analysis Depth Update

## Implementation

- Graph facts (incoming argument types, returns and class-field reference
  joins) notify their readers, including readers of empty facts. A bounded
  queue re-evaluates dirty scopes and replaces their edge/classification
  contributions; it no longer sweeps every scope every round.
- Incremental Analyzer reuses immutable complete graph results for identical
  source/entry-point snapshots. Edits invalidate the graph result; unchanged
  Source objects still retain their parsed CFGs. This is not yet a persistent
  or fine-grained incremental graph-result solver across file edits.
- Symbolic function summaries are cached process-locally in atomic conservative
  package/import components. Static imports and project-root name references
  join components, namespace membership and source hashes are in the key.
  A changed component is solved from empty summaries; unchanged components
  can seed the fixpoint. Observed cross-component dependencies disable reuse.
  Incomplete scans are not cached. LRU limits cover function count and
  approximate trace/heap units, not an exact RSS ceiling. The disk cache
  continues to store complete JSON taint findings, not individual summaries.
- Scalar closure captures are symbolic and substituted at direct lexical calls;
  direct nonlocal writes are weakly joined (not necessarily destructive kills).
  Escaped closures, captured heap aliases, arbitrary global mutations and
  lexical shadowing through complex paths are not fully modeled.
- Known context manager entry/exit calls use the same manager identity and
  apply selected heap effects, including async methods. Unknown suppression
  predicates and exception arguments remain conservative approximations;
  generator context managers and full exception semantics are not supported.
- Call graph recognizes project-class unions, Optional/Annotated, generic
  origins (not type arguments) and simple isinstance narrowing. These are
  may-type hints, not a type checker; structural Protocol, generic substitution,
  arbitrary predicates and dynamic type manipulation are not modeled.
- The factory-result field read regression was fixed by evaluating the receiver
  expression before resolving its field/slot. Independent labels were retained.
- Broken Shop benchmark uses the same audit/profile checks and environment.
  Default profile CLI scope remains unchanged. No fixture ground truth changed.

## Accuracy regression

The Windows dev9 reference (maintainer): Broken Shop TP37 FP0 FN0, 7/7 edges,
12/12 controls; 69/69 with equal checks, median 77.22 ms, Python allocation
peak 3.15 MiB, taint 54% of timed profile. Local dev10: TP37 FP0 FN0,
7/7 graph edges, 12/12 controls, audit/profile 68/68 (environment-dependent).

The expanded synthetic corpus has 314 distinct cases: the former 122 plus
24 transfer/control contracts crossed with eight sink contracts. Labels are
authored independently of analyzer results and include 145 negative cases.
On the exact same expanded corpus: dev9 TP137 FP0 FN32; dev10 TP169 FP0 FN0,
145/145 negative cases, no scan errors. This is not production accuracy;
many scenarios share a propagation contract, and only selected taint rules
are scored. Broken Shop scores a broader selected set of rules, not every rule.

## Performance

Python 3.12 Linux, same source snapshots, three timing-only profile runs,
legacy three-check scope. Warm median uses the second and third incremental
runs; graph cold/warm measured once in a single incremental Analyzer. Milliseconds.
These samples are noisy, not strict hardware-normalized comparisons.

| Target | Profile dev9 cold | dev10 cold | dev9 warm | dev10 warm | Graph dev9 cold | dev10 cold | dev10 warm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Broken Shop | 65.66 | 62.46 | 54.59 | 21.86 | 55.14 | 39.25 | 1.96 |
| DeadCode dev9 source | 3395.04 | 2802.50 | 3719.51 | 247.73 | 1618.75 | 581.18 | 2.94 |
| packaging source | 1039.51 | 1055.22 | 767.79 | 472.19 | 996.48 | 412.75 | 3.70 |
| wheel source | 265.03 | 213.35 | 340.73 | 84.88 | 108.49 | 127.85 | 2.29 |

Warm graph speed reflects an unchanged-snapshot cache hit, not a faster fresh
graph solver. Cold graph for wheel and cold profile for packaging did not
improve in these samples. The universal 1.5–3x cold-taint target is not met.
The warm profile cache hit counts were 68, 168, 321 and 53 functions.
No large external repo, Windows environment or competing scanners were
available locally; Ruff, Bandit, Vulture, Semgrep, Pyright were not installed.
No externally sourced competitive results are claimed.

## Parallelism experiment

Independent benchmark cases may use `deadcode-suite benchmark --workers 2`
(up to eight portable spawn workers). Whole-project shared-state analysis is
not parallelized. Three subprocess samples (median wall time with JSON output):
1 worker 458 ms, 2 workers 448 ms, 4 workers 379 ms. Results (all expected and
actual rule locations in order) matched exactly. Default remains serial to
avoid startup/memory costs on small runs.

## Regression gate and verification

CI checks all annotated cases and strict Broken Shop; the wheel build job
also exercises two benchmark workers. The opt-in
`benchmarks/performance_gate.py baseline.json candidate.json --max-ratio 1.25`
compares matching profile configurations; use the same host and source
snapshot. No absolute timing gate on shared CI runners, which can be noisy.
The remote OS/Python matrix is not a substitute for local Windows verification.

Local unit tests include cache equality and dependency/namespace invalidation,
graph reuse and invalidation, closure/nonlocal effects, async exit effects,
union narrowing and the full synthetic corpus.
