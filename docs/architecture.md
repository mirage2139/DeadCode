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
  branches, loops, break/continue and return/raise are modeled. Try/with/match
  interiors and expression-level control flow are opaque or conservatively
  approximated. Reaching definitions tracks simple name bindings and uses, not
  heap locations or path predicates. Worklist budget is 50,000 transfers per scope.
- Security has syntactic rules plus initial may-taint analysis. Source is
  builtin input (including simple imported alias); sinks are selected execution
  and deserialization calls. Summaries apply to direct undecorated module-level
  calls with ordinary arguments. The analysis propagates receiver and argument
  taint through unknown calls. It does not resolve heap aliases, globals across
  scopes, methods, nested functions, comprehensions, callbacks, dynamic imports,
  sanitizer contracts, exception paths, or all argument forms. Traces are
  bounded to 32 steps and 32 origins per value; one representative trace is
  emitted per sink finding. Summary convergence is capped at 16 rounds;
  exceeding a worklist/summary bound is reported as incomplete. This is
  deliberately not proof of exploitability, and absence of findings is not a
  security guarantee.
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
