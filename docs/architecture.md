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
  plus selected plain top-level instance methods. The shared class index resolves
  a single statically known project-local base and simple overrides. Allocation-
  site references are propagated through local name aliases, receiver fields and
  concrete list/tuple/dict slots. Weak heap writes preserve prior taint at a site;
  unknown indices use a wildcard and may overapproximate. Basic append/get are
  modeled. Tuple unpacking, slices, arbitrary mutations, external aliases,
  interprocedural reference returns, general object parameters, multiple
  inheritance, descriptors, dynamic attributes, method rebinding, virtual self
  dispatch through inherited methods, and nested scope/global-state effects are
  incomplete. Class body execution is not modeled. Call summaries transfer
  scalar taint and receiver-field values, not a fully shared interprocedural heap.
- Boolean facts on direct assignments and negation refine true/false CFG edges
  for taint only; joins union facts. Unknown conditions retain both paths.
  This is neither a constraint solver nor full path-sensitive execution.
- Source-origin categories are stdin, environment, argv and HTTP. Multiple
  categories can reach one sink; JSON exposes optional taint_kinds while a
  representative trace is preserved. SQL sink matching uses method names, not
  runtime database types; filesystem path use alone does not establish traversal.
  The SQL model ignores separate bound parameter values and recognizes a narrow
  numeric constraint, not arbitrary escaping/validation. Unknown transformations
  invalidate numeric constraints. Sources, sinks and sanitizer models are incomplete.
  Traces are bounded to 32 steps and 32 origins per value (also used to bound
  reference sets). Summary iteration is capped at 16 rounds; budget failures
  are reported as incomplete, and truncation can lose evidence. Findings are
  not proof of feasibility or exploitability; absence is not safety.
- Credential literals are heuristics based on known names, selected token/PEM
  formats and entropy in sensitive contexts. No network verification, full
  filesystem secret search, history scan or guarantee of redaction. Source
  snippets from recognized credential files are withheld even for taint-only mode.
- Interactive correlation groups known related rule families at the same
  path and line, retaining every raw finding and its confidence, trace and
  recommendation. Group counts are not counts of unique vulnerabilities.
  JSON and plain text remain raw; `Report.correlated()` exposes groups.
- Call graph analysis indexes unambiguous module-level functions and selected
  instance methods, constructors and simple inherited methods. A separate CFG
  may-points-to pass over local assignments and aliases adds possible call edges;
  lexical function references remain conservative roots. Method IDs use
  module.Class:method; legacy function IDs and JSON fields remain unchanged.
  Heap-derived receiver edges, dynamic dispatch, arbitrary argument/return
  references, local imports and nested functions are incomplete. Unresolved
  calls include external libraries and builtins. Closed-world DC108 remains
  an opt-in review candidate, including methods.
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
