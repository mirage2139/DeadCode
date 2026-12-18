# Roadmap

## 0.1 — native foundation (in progress)

- [x] Package, CLI, SDK, configuration and Apache 2.0
- [x] AST discovery, native rules, dependency metadata, environment and repository checks
- [x] Structured JSON/text outputs and initial regression suite
- [ ] Verify distribution name and release workflow before PyPI publication
- [ ] Test on varied real projects; document precision and missed cases

## 0.2 — Code intelligence

- Scope-aware symbols and imports, call graph and candidate unused definitions.
- Better module resolution, explicit entry points, framework-aware exclusions.
- Incremental scanning, baselines, diff-aware reporting and project metrics.
- Document and validate SARIF output.

## 0.3 — Security and EnvGuard

- Taint-aware rules and secret detection with redaction.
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
