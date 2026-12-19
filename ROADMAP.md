# Roadmap

## 0.1 — native foundation (in progress)

- [x] Package, CLI, SDK, configuration and Apache 2.0
- [x] AST discovery, native rules, dependency metadata, environment and repository checks
- [x] Structured JSON/text outputs and initial regression suite
- [ ] Verify distribution name and release workflow before PyPI publication
- [ ] Test on varied real projects; document precision and missed cases

## 0.2 — Code intelligence

- [x] Initial project-wide name index and lexical scope checks for candidate unused definitions and bindings.
- [x] Initial direct module-level call/reference graph and opt-in reachability with explicit roots.
- [x] Initial statement CFG and reaching-definitions worklist.
- [x] Initial try/except/else/finally CFG and compact terminal flow output.
- [x] Initial receiver/field/method analysis in taint summaries.
- [x] Local allocation-site aliases, single-inheritance method lookup and method call graph edges.
- [x] Initial literal container slots and Boolean-edge refinement.
- [x] Selected call-site-sensitive allocation identities, direct local imports and callback contexts.
- [x] Bounded interprocedural call-graph may-types, class-wide field joins, explicit context-manager CFG, and selected nested scope/async resolution.
- [ ] General interprocedural points-to, richer dynamic dispatch, closure cells and full lexical import semantics.
- Better module resolution, explicit entry points, framework-aware exclusions.
- [x] Process-local incremental parse/CFG/index reuse, report baselines and Git changed-file views.
- [x] SARIF 2.1.0 export and schema validation.
- [x] Static C3 MRO and selected interprocedural reference/field summaries.
- [x] Opt-in trusted persistent taint-result cache with whole-input invalidation.
- [x] Dependency-driven graph worklist, process-local component summary invalidation, unchanged graph reuse.
- [x] Direct scalar closure captures/nonlocal writes and known context-manager exit effects.
- [ ] Fine-grained persistent dependency-aware summary recomputation, partial graph result invalidation and changed-line attribution.
- [ ] Broader repository metrics and code scanning integrations.

## 0.3 — Security and EnvGuard

- [x] Initial dynamic query, TLS and credential literal heuristics.
- [x] Password-like weak hash and silent exception heuristics; offline virtual environment selection.
- [x] Initial bounded input-to-sink taint summaries and trace evidence.
- [x] Selected environment, CLI, Flask, SQL and filesystem taint models; narrow SQL constraints.
- [x] Interactive finding-family correlation and synthetic benchmark corpus.
- [x] Source categories, credential format/entropy heuristics and real-project profiling.
- [x] Explicit FastAPI route inputs, annotated Django/Starlette request fields, SQL contract regressions.
- [ ] Broader framework models, sanitizer contracts, exception precision and secret detection.
- OSV/advisory-backed vulnerability checks and dependency graph.
- Lockfile, optional groups and reproducibility support.
- Optional vetted Ruff, Bandit and Vulture adapters; correlation and deduplication.

## 0.4 — RepoDoctor

- Project-specific repository policies, CI/CD and container checks.
- Explainable evidence-based release gates, HTML reports and CI integration.
- Public plugin interface and rule metadata.

## Later — GhostTrace and additional languages

- Opt-in runtime traces on authorized workloads; do not treat unobserved code
  as definitely dead. Separate privilege-sensitive tracing from static analysis.
- Evaluate C++ and other language adapters with Tree-sitter or appropriate parsers.
- Native acceleration only if profiling and benchmarks substantiate the need.

Milestones are proposals, not delivery dates or existing features.

## dev11 — Bandit compatibility stabilization

- [x] Pin and inventory Bandit 1.9.4 (75 active IDs).
- [x] Map all reference families to native checks; opt-in broad review for B404/B603.
- [x] Remove confirmed duplicate signals and infrastructure ID collisions.
- [x] Add lexical import/alias resolution and selected local constructor tracking.
- [x] Add representative positive/negative tests and an executable parity gate.
- [x] Expand Broken Shop with labeled static cases; preserve its strict gate.
- [x] Run focused comparison with Bandit on the existing independent corpus.
- [ ] Review remaining parameter, framework, alias, severity and real-project edge cases.
- [x] Confirm all 14 candidate CI jobs and the scoped representative release gate.
- [x] Bump to dev11 pre-alpha; full semantic parity is not a release claim.

## dev12 — Deep Semantic Analysis (in progress; version remains dev11)

- [x] Experimental bounded abstract return-type domain, branch joins and
  singleton identity refinement, literal arithmetic, context-specific calls
  through unambiguous module aliases, and explicit unknowns.
- [x] Read-only SDK/CLI preview, separate Broken Shop semantic labels and CI gate.
- [x] Add bounded builtin numeric operations, immutable tuple shapes, finite
  loops, coroutine / direct await and generator classification.
- [ ] Extend exception, closure, decorator, mutable container, yielded type,
  dynamic dispatch and framework semantics; integrate with existing points-to,
  CFG, taint and security analyses.
- [ ] Complete framework-specific semantics and interprocedural data flow tests.
- [x] Reach at least 300 automated tests and 300 labeled semantic scenarios
  (701 tests including 397 rule-labelled matrix cases; not a third-party corpus).
- [x] Add pinned Pyright 1.1.414 scoped reference inventory, normalized parity
  matrix, and CI validation of reference differences.
- [x] Resolve supported recursive contexts with a bounded dependency worklist;
  integrate plain-class C3 dispatch and optional call-graph evidence.
- [ ] Extend recursive convergence to unresolved contexts, full points-to and
  CFG/taint propagation; retain incomplete status for unsupported cases.
- [ ] Compare against Pyright, Mypy, Pylint, Semgrep, and CodeQL if available;
  run on real repositories including fin, record memory/time and verify no
  regressions, Bandit coverage, and exact-candidate verification before the
  dev12 version bump. Reproduce the checks locally when hosted runs are disabled;
  record the interpreter/platform combinations actually tested.

dev13 (architecture intelligence) and dev14 (GhostTrace runtime evidence) remain
subsequent milestones, not released features. They do not bypass the dev12 gate.

### dev12 — Advanced Points-to / Astroid reference milestone

- [x] Experimental AST-only per-instance heap, context-sensitive calls,
  mutable list/dict slots, field-sensitive method effects, bounded may-alias
  sets and weak updates with allocation-site evidence.
- [x] Read-only `objects` CLI and `Analyzer.objects()` SDK, with explicit
  resource limits and conservative unknown effects.
- [x] Raise the scoped test and synthetic semantic inventory to at least
  1500 automated tests and 1000 distinct rule-labelled scenarios.
- [x] Add hand-labelled Broken Shop object cases and pinned Astroid 4.4.1
  external inference comparison; differences remain visible and version-pinned.
- [ ] Extend the reference corpus to independent real repositories; complete
  Astroid parity scope across descriptors, decorators, generators, closures,
  exceptions and dynamic imports. The current comparison is not full parity.
- [ ] Integrate object may-alias states with CFG, recursive worklist and taint;
  add path correlation and model unsupported dynamic effects.
- [ ] Complete remaining dev12 release gates above; do not promote dev11
  until independently verified.
- [x] Run Astroid reference over both deterministic matrices (1229 cases);
  retain normalized reference digest, scores and explicit differences.
- [x] Record a pinned fin performance smoke test on all 191 Python files at
  `f75a94e` without executing target source. This checks resource use and parse
  coverage, not ground-truth accuracy.
- [x] Drive bounded heap transfers over the statement CFG with per-path identity refinement;
  expose observed edges in the SDK/CLI and compare independent scalar and heap return evidence.
- [x] Extend the pinned Astroid comparison to the unchanged CPython 3.12.0 colorsys module
  (6/6 native, 6/6 Astroid on documented return types). Broad external parity remains open.
- [x] Carry points-to heap state through bounded immutable `for` iterations, and through
  interprocedural calls via statically known plain function aliases and parameters.
  Retain limits and unknown effects for unsupported iterators and callbacks.

- [x] Add an independent, complete top-level-function sample of unchanged Click
  and boltons modules with an explicit reference oracle; retain unknowns
  and disagreements in the committed report. This does not close parity.
- [x] Improve the pinned external return-shape baseline from 0/9 to 6/9
  without new disagreements; keep the three unknowns explicit and add
  independent false-positive controls.
- [x] Refuse scalar call claims for volatile global names and implicit local
  bindings, even when the name was imported through an alias.
- [x] Follow proven builtin exceptions to ordered handlers in the bounded
  object CFG; retain unknown for opaque exception effects.
- [x] Preserve normal returns across certified pure tail-call cycles, retaining
  incomplete status for cycles without normal evidence. Add frozen CPython
  recursion controls; this is not a mutable-heap fixed point.
- [x] Prove bounded recursive singleton-slot idempotence for precise existing
  list/dict slots; retain limits for uncertain aliases, changed slots and
  unsupported effects. Compare matched local resource profiles.
- [x] Compare bounded recursive heap snapshots across a proven literal-store
  footprint; check finite effects, exact aliases, and abstention against
  independent first-party CPython oracles.
- [x] Preserve exact rooted reference identities in narrowly modeled recursive
  slot replacements, and independently measure benign Toolz return shapes
  and mapping effects without executing third-party source.

## dev13 — Architecture intelligence (preview)

- [x] Add an opt-in module graph with located import sites, cycle components
  and configurable direct dependency direction rules.
- [x] Separate module-scope observations from function-local imports; preserve
  incomplete status for ambiguous modules and unreadable source.
- [x] Report concrete cycle witnesses, configurable fan-in/fan-out thresholds,
  and unreachability candidates below explicitly configured roots.
- [x] Add versioned import-boundary rules for direct and transitive paths,
  with located witnesses and checks against representative project layouts.
- [x] Support explicit disjoint import roots and test located dependency
  witnesses and absence controls on pinned packaging and PyYAML sources.
- [x] Support exact sanctioned gateways for transitive rules and detect bypasses;
  exercise independent positive and negative policy witnesses on pinned Click,
  packaging, PyYAML and representative source-root arrangements.
- [x] Offer an opt-in runtime-oriented view with reported type-only import sites
  and fail-closed checks for ambiguous or visibly changed typing flags.
- [x] Support exact public entry modules within forbidden packages and cross-layer
  cycles with located sites. Check real packaging, Click, PyYAML and Matplotlib layouts.
- [ ] Broaden coverage across project conventions and refine dependency policies.
  Preview does not release dev13.

## dev14 — GhostTrace runtime evidence (preview)

- [x] Passively import bounded first-party coverage artifacts and, on explicit
  same-checkout assertion, annotate locations in an existing static report.
- [x] Keep missing, excluded and unknown observations distinct; leave static
  findings and severity unchanged.
- [x] Bind explicitly selected, unchanged source files to each evidence artifact
  and compare observed lines between coverage runs.
- [x] Compare two to eight supplied workloads, separating measured gaps from
  unknown lines; validate with real coverage.py JSON exports and bound snapshots.
- [x] Import LCOV line data in addition to JSON and compare mixed formats;
  keep unreported and excluded measurements distinct from explicit misses.
- [ ] Extend alignment beyond selected source snapshots and validate more
  workloads and independent producers. Preview does not release dev14.

The milestone versions continue to follow the checks above. No later numbered
milestone is defined by this roadmap.
