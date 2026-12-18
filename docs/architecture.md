# Architecture

The first version uses Python 3.11+ standard library AST parsing and the
`packaging` library for Python requirement/version semantics. No C++ is
justified before profiling identifies a bottleneck.

```text
CLI / Python SDK (Analyzer)
    -> Config
    -> Discovery / parsed AST index (one parse per source)
    -> Code, Security, Architecture checks
    -> Project metadata: Dependencies, Env, Repo
    -> Findings + ScanErrors -> deterministic Report -> text / JSON
```

The check modules return structured findings without printing or changing source.
Every finding has a rule identifier, category, severity, relative path,
one-based line (1 for project-level metadata), explanation, recommendation
and qualitative confidence. Confidence is not a probability.
Report completeness describes surfaced operational errors, not semantic coverage.
The optional `Analyzer.run(on_stage=callback)` hook receives stage labels, independent of presentation. The interactive CLI uses this hook for a single progress line without delaying scans. The public SDK is pre-alpha and may change before 1.0.

## Scope and trust boundaries

- Intended for local Python project directories. Never imports scanned modules,
  runs their commands or reads installed dependencies by importing them.
- No network, vulnerability database, package installation, autofix or secrets
  extraction. No remote repository fetching.
- Python source files use detected encoding and a 2 MiB limit; unreadable,
  oversized or unparsable sources produce errors. Standard excluded directories,
  user exclusions and symlinks are skipped intentionally.
- Not a sandbox: use OS resource limits and a read-only checkout when scanning
  arbitrary hostile data; pathological ASTs, concurrent file mutations and
  resource exhaustion are not fully protected against.
- Import checks are syntactic and intentionally conservative, not lexical
  resolution or whole-program reachability. Dynamic name access lowers unused-import confidence rather than suppressing every candidate in a file. Import side effects, dynamic use,
  re-exports, shadowing and string-based access can change conclusions.
- The symbol index overapproximates project-wide references by name, attributes,
  imports and string tokens; it is not exact call resolution or reachability.
  Module-level candidates have low confidence because external callers and
  framework registration may be invisible. Decorated definitions, common entry
  names, package initializers and classes with bases are skipped. Function-local
  checks use Python's built-in symtable and suppress common dynamic scope access,
  captured names and decorated callback parameters. They do not model per-assignment
  liveness, methods as unused definitions or path-sensitive data flow.
- CFG uses statement nodes for module and function scopes; literal Boolean
  branches, loops, break/continue and return/raise are modeled. Ordinary try
  statements route possible exceptions to a dispatch node, conservatively
  consider every handler and an unhandled route (except for a bare handler),
  and clone finally per continuation target. Exceptional edges join pre- and
  post-statement state. Exception types, suppression, handler-name lifetime,
  expression-level exceptions, and overriding return values in finally
  are not precisely modeled. With, match and try-star remain opaque.
  Reaching definitions tracks simple name bindings and uses, not heap locations
  or path predicates. Budgets: 10,000 CFG blocks and 50,000 worklist transfers
  per scope. Duplicated finally blocks share source lines; unreachable reporting
  excludes a line if another modeled copy is reachable.
- Security may-taint tracks values through CFGs and direct undecorated functions
  plus simple methods of non-inherited, undecorated top-level classes.
  A direct constructor assignment establishes a receiver type; the analysis
  tracks single-level receiver fields and weakly merges method field updates.
  Ambiguous receiver types do not dispatch. Aliases, inherited/overridden methods,
  dynamic attributes, descriptors, class-body execution, nested scopes, global
  state, indirect callbacks, local imports, sophisticated argument binding
  and heap/container mutation are not modeled precisely. The standalone call
  graph remains module-function-only. Unknown calls conservatively propagate
  receiver and arguments. SQL sink matching uses method names, not runtime
  database types; filesystem path use alone does not establish traversal.
  The SQL model ignores separate bound parameter values and recognizes a
  narrow numeric-conversion constraint, not arbitrary escaping/validation
  or a universal sanitizer. Numeric constraints are invalidated by unknown
  transforms and do not suppress other sink categories. Source models are
  explicit, incomplete and do not cover every framework or entry point.
  Traces are bounded to 32 steps and 32 origins per value; one representative
  trace per sink finding. Summary convergence is capped at 16 rounds;
  exceeding a worklist/summary bound is reported as incomplete. Findings
  are neither proof of feasibility nor exploitability; absence is not safety.
- Interactive correlation groups known related rule families at the same
  path and line, retaining every raw finding and its confidence, trace and
  recommendation. Group counts are not counts of unique vulnerabilities.
  JSON and plain text remain raw; `Report.correlated()` exposes groups.
- Call graph analysis indexes unambiguous module-level functions, simple global
  imports, direct calls and function references. Module-level statements across
  scanned modules, decorated functions, literal exports and configured entries
  supply conservative roots; DFS-like reachability follows the known edges.
  Closed-world DC108 is explicitly opt-in; its results are candidates. Methods,
  nested functions, local imports, dynamic calls and general points-to analysis
  are not resolved. Unresolved calls include external dependencies and builtins.
- Architecture supports identifiable root and src-layout modules and direct
  imports (including relative imports); ambiguous module names, dynamic imports,
  namespace setup and runtime import conditions are not modeled.
- Dependencies cover static PEP 621 direct requirements and straightforward
  requirements.txt entries. Nested includes, constraints, options, editable
  installs and continuations are not supported and yield incomplete reports.
  Optional groups, lockfiles, transitive conflicts, extras and nonstandard
  metadata are not analyzed. Direct URL provenance is not verified.
- Environment selection detects conventional project virtual environments and
  reads their pyvenv.cfg and dist-info metadata without code execution. It does
  not resolve system-site packages, .pth paths, legacy egg or editable hooks.
  Missing distribution metadata is not proof that a package cannot be imported.
  Marker evaluation uses target Python version and current host platform;
  cross-platform emulation and transitive resolution are not implemented.
  Selection can be overridden with --environment active or a project directory.
- Repository checks are presence heuristics, not quality or security scores.

## Extension direction

A future rule protocol should allow check registration with explicit capabilities,
stable IDs, golden test fixtures and report schema compatibility. External
analyzer adapters must keep their execution opt-in, review licenses and
normalize findings instead of claiming identical semantics. Cache and parallel
parsing should be measured before adding native extensions.
