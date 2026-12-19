# FlowTrellis

FlowTrellis is a local Python repository analyzer. Use it to find candidate unused code, dependency cycles and other issues, without importing or running the application being reviewed. Reports include locations and confidence, not proof that code is unused or vulnerable.

**Product alpha: 0.1.0a1.** Install from this repository or its wheel; there is no PyPI release. The product ships the DeadCode engine (0.1.0.dev11) plus features marked preview below. This alpha does **not** release dev12 or change the meaning of its gates, baselines, or historical reports.

## Install and try

Use Python 3.11+ in a fresh virtual environment. From this checkout:

```sh
python -m pip install .
flowtrellis --version
flowtrellis code . --offline --format json
```

With a downloaded wheel, replace the install step with `python -m pip install ./flowtrellis-0.1.0a1-py3-none-any.whl`. If you installed an earlier alpha, use a fresh environment so that two distributions do not share the legacy command. A tiny SDK example:

```python
from flowtrellis import Analyzer
report = Analyzer(".", checks=["code"]).run()
print(report.complete, len(report.findings))
```

The existing `deadcode-suite` command, `deadcode_suite` import, and `[tool.deadcode-suite]` settings remain valid. They are part of this distribution, **not** a second package to install beside it. Older commands below still work.

## Use as a Codex skill

Install the Python tool in an environment available to Codex, then ask Codex:

```
$skill-installer install https://github.com/mirage2139/flowtrellis-skill/tree/main/skills/flowtrellis
```

For a repository-local install without GitHub access, run `flowtrellis skill-path` and copy the displayed directory to `.agents/skills/flowtrellis/` inside the chosen repository (keep any existing skill intact). The wheel includes the same skill; installing the wheel alone does not change Codex settings. If discovery has not refreshed, restart Codex. Try: **`$flowtrellis проверь этот Python-проект на неиспользуемый код и укажи строки`**. See [Codex agent skills](https://developers.openai.com/codex/skills/).

## Experimental architecture and runtime evidence

These opt-in previews are available from the source checkout. They don't
change the default audit, the alpha distribution or the engine release gate.

```sh
flowtrellis architecture-preview . --format json
flowtrellis ghosttrace --coverage artifacts/coverage.json  # or an LCOV .info file
```

[Architecture preview](docs/dev13-architecture-preview.md) maps local imports,
cycles and optionally layered architecture rules. [GhostTrace preview](docs/dev14-ghosttrace-preview.md)
reads already collected first-party coverage; it never runs the target code,
hooks a process or treats unobserved lines as dead code. See [milestone verification](docs/milestone-verification.md)
for local checks and remaining release prerequisites. [Optional reference engines](docs/upstream-reuse.md)
provide separate evidence without changing the audit.

## Verify code written by an agent

```sh
flowtrellis verify ./project --scope code --changed HEAD
flowtrellis verify ./project
```

The first command scans the project but only reports findings that touch
changed paths. The second runs the full native audit. Both emit JSON for
an agent or a person to interpret: `0` means clear at the configured threshold,
`1` means findings meet the threshold, and `2` means incomplete or invalid.
With `--changed`, the JSON `changed_coverage` separates parsed Python, verified
removals, non-Python paths, and Python paths the analyzer could not review.
Lower-severity findings remain visible. Add `--baseline FILE` to compare with
a trusted native report baseline, not to hide unresolved new findings.
On a known pre-change snapshot, create one with
`flowtrellis audit ./project --offline --format json --write-baseline /trusted/outside/baseline.json`
(use `--checks code,architecture` for a `verify --scope code` baseline).
For one native heap explanation, add `--heap MODULE:FUNCTION`: the report
shows bounded, located model events and known limits. If that explicitly
requested analysis is unknown or incomplete, the gate exits 2.
The gate neither calls a model nor runs or edits target code; verify changes
and run the project's own trusted tests separately.

## Terminal interface

Run `deadcode-suite` (current directory) or `deadcode-suite audit ./project`
for a compact report in the terminal. The default interactive interface includes
an ASCII banner, a single live progress line reflecting actual scan stages,
severity groups, file locations, confidence and a summary. Related findings at the
same location and in the same known rule family share context in interactive
output; raw findings, counts, exit status, plain output and JSON are unchanged. No dashboard,
browser or separate windows are required.

```powershell
deadcode-suite audit .\broken_project
deadcode-suite audit .\broken_project --verbose --context
deadcode-suite audit .\broken_project --min-severity medium
deadcode-suite audit .\broken_project --no-animation
deadcode-suite audit .\broken_project --plain
deadcode-suite audit .\broken_project --format json > report.json
```

`--verbose` expands recommendations and full traces in interactive results. Default interactive traces show endpoints and the number of hidden intermediate steps. Plain/JSON output retains full traces. `--context` shows one neighboring line on each side from the scanned Python snapshot; it is opt-in and may reveal sensitive source. Files with a reported DC208 credential candidate have their snippets withheld. Do not share source-context output without reviewing it. `--min-severity medium` filters displayed findings, including JSON, but exit status still considers every finding. `--plain` retains
the original text output. Redirected output is always plain or JSON, never
animated. Set `NO_COLOR` to suppress color. On Windows, virtual-terminal
processing is enabled where supported; otherwise interactive reports use ASCII
without color or animation. Ctrl+C cancels the scan (exit 130).

## What's implemented

| Command | Current native checks |
| --- | --- |
| `code` | Potential unused imports, module-level functions/classes, unread local bindings/parameters, unreachable statements and branching complexity |
| `security` | Dynamic execution, shell subprocess calls, risky deserialization, legacy hashes, password-like weak hashing, bare/suppressed except, disabled TLS verification, dynamic query construction and possible hardcoded credentials |
| `architecture` | Potential cycles between identifiable local Python modules |
| `dependencies` | Duplicate and unconstrained direct dependency declarations |
| `env` | Compare declared Python and direct packages against project virtual environment metadata or the active interpreter |
| `repo` | Presence of conventional README, license, gitignore and test locations |
| `audit`, `scan` | All six categories in one report |

All checks operate locally. The scanner does not import, execute or modify the
target's Python code, install its dependencies or send source to a service.
It does not provide CVE detection, a fully resolved call graph, comprehensive taint analysis, program tracing or a
production-readiness certification.

## Call graph and reachability

```powershell
deadcode-suite graph .\broken_project
deadcode-suite graph .\broken_project --entry-point app:error_handler
deadcode-suite audit .\broken_project --closed-world
deadcode-suite graph . --format json > graph.json
```

The graph identifies project-local module-level functions, direct calls, selected
instance methods and constructors under simple global bindings.
Local allocation-site aliases and possible receiver types contribute call edges.
Method IDs use `module.Class:method`; existing module-function IDs are unchanged. It includes observed roots
from module-level references, decorated definitions, literal `__all__` exports
and explicit `--entry-point module:function` options (repeatable).

The optional closed-world mode replaces overlapping DC104 candidates with DC108
reachability candidates, including otherwise referenced functions in unreachable
chains. Supplying an explicit entry point on a code/audit command also enables
this mode. It is not proof of dead code; unresolved calls, external users,
framework registration, dynamic dispatch and nested scopes are not fully modeled.
The ordinary audit remains open-world.

## Control flow, reaching definitions and taint

```powershell
deadcode-suite flow .\project
deadcode-suite flow .\project -v
deadcode-suite flow .\project --plain
deadcode-suite flow .\project --format json > flow.json
deadcode-suite taint .\project --context -v
deadcode-suite taint .\project --format json > taint.json
```

The statement-level CFG has entry/exit nodes, conditional edges, loop back
edges, break/continue and return/raise. Boolean literal branches are pruned.
Ordinary try/except/else/finally has conservative exception dispatch and separate
cleanup routes for normal and abrupt completion. With/async with model entry
and exit paths; match and exception groups remain opaque. DC109 flags modeled unreachable statements and avoids overlapping
DC102 locations. Default flow text places labeled edges beside source-ordered
blocks and class-qualified scope names; `-v` expands reaching definition/use links, while `--plain` retains
the detailed text layout. Block IDs are graph-local and can change between versions.

The experimental may-taint engine models selected sources, sinks and transformations:

- Sources: builtin input, os.getenv, os.environ, sys.argv and selected
  Flask request attributes/methods, using unambiguous global and selected flow-resolved local imports.
  Explicit FastAPI route parameters (Query/Path/Body/Form/Header/Cookie/File,
  including Annotated) and selected annotated FastAPI/Starlette/Django request fields are modeled.
- Sinks: eval/exec, os.system, literal subprocess shell=True, pickle/dill loads and selected unsafe loaders
  (DC211), possible SQL execution through execute/executemany/executescript
  (DC212), and selected file path operations (DC213).
- Direct module-level functions and selected project-local instance methods,
  including constructor fields, local object aliases, static C3 lookup for known project-local bases,
  and weak allocation-site heap updates. Direct function summaries carry selected returned references
  and parameter-field effects; aliases and factory-returned objects are modeled within the supported subset.
  Returned allocations are distinguished by a bounded call-site context. Known
  function aliases and one-level explicit callback argument contexts are modeled. Known list/tuple/dict slots and
  nested reads/writes are tracked, with wildcard slots for unknown indices.
- Boolean constant propagation and branch-edge refinement for modeled Boolean
  facts, simple Boolean guards, short-circuit evaluation and conditional expressions. This does not solve general path predicates.
- Separate source categories (`stdin`, `environment`, `argv`, `http`) are
  attached to taint findings as `taint_kinds` in the SDK/JSON and terminal.
- SQL-specific constraints: separately supplied query parameters are not SQL
  text; builtin int conversion is treated as numeric-constrained through simple
  string conversion/formatting/concatenation. Other sink categories retain
  numeric taint. Unknown calls invalidate numeric constraints; generic
  sanitizers are not assumed safe.

Credential detection (DC208) also recognizes selected token/private-key formats,
sensitive dictionary/attribute/keyword literals and generic sensitive names
with an entropy threshold. No literal values are included in findings. Context
redaction covers recognized credential files even in taint-only scans.

All findings are review candidates, including SQL method-name heuristics and
path-use findings (which do not establish SQL injection or path traversal).
Traces contain locations and labels, not raw input values. Verbose terminal
output separates object identity evidence from data-flow steps; neither is a runtime trace. The security/audit
commands include these checks; the taint command isolates them.

Example SDK:

```python
graphs, errors = Analyzer("./project").flow()
report = Analyzer("./project").taint()
for finding in report.findings:
    for step in finding.trace:
        print(step.path, step.line, step.label)
```

Scope limits are detailed in [architecture](docs/architecture.md). Findings
are hypotheses, not proof of exploitability. Dynamic dispatch, general interprocedural object identity, global state, general container
mutation, arbitrary nested closures, exception matching, arbitrary sanitizer contracts and
framework behavior are not fully modeled. Absence of findings is not assurance.

`report.correlated()` returns tuples of related findings for display; it does not
remove or merge raw evidence. Each grouping is location- and rule-family-based,
not a proven shared root cause.

## Synthetic benchmarks

```powershell
deadcode-suite benchmark
deadcode-suite benchmark --format json
deadcode-suite benchmark --workers 4
```

The built-in corpus scans temporary synthetic snippets without executing them
or writing into a target repository. It compares labeled rule/line pairs and
reports per-case duration, true positives, false positives, false negatives
and errors. A failed expectation returns exit 1. The 314-case curated corpus (including a matrix of independent source/propagation and sink contracts)
is a regression check, not an estimate of real-world precision or recall.

## Real-project profiling and comparison

```powershell
deadcode-suite profile . --repeat 3
deadcode-suite profile . --repeat 3 --format json
deadcode-suite profile . --repeat 3 --incremental --timing-only
```

Profile defaults to repeated code/security/architecture scans; select identical checks with
`--checks all` or `--checks code,security,architecture` on audit/scan/profile.
Use the same `--environment` selection when comparing environment-dependent results.
Profile reports median wall time,
cold duration, incremental warm median/speedup, stage medians, percentages, AST node count, throughput and a separate tracemalloc peak (Python allocations, not process RSS). Use --timing-only to skip memory instrumentation. Incremental profiling keeps a process-local cache and reports the last timed pass cache statistics.
It never imports target code. For same-input release comparisons use
`benchmarks/compare_versions.py --baseline PATH_TO_BASELINE_SRC PROJECT` with trusted
DeadCode source directories. Optional `benchmarks/compare_tools.py PROJECT`
compares separate security/code CLI runs with installed Bandit, Vulture and Ruff; those
tools are not DeadCode runtime dependencies. Different rule sets mean finding
counts cannot establish precision, recall or superiority. See
[benchmark notes](docs/benchmarks.md) for measured examples and limitations.

## Incremental SDK, Git diff, baselines and SARIF

```powershell
deadcode-suite audit . --diff HEAD
deadcode-suite audit . --write-baseline deadcode-baseline.json --fail-on never
deadcode-suite audit . --baseline deadcode-baseline.json
deadcode-suite security . --format sarif --output deadcode.sarif
deadcode-suite audit . --cache-dir "$env:LOCALAPPDATA\DeadCode\cache"
```

Diff mode requires a Git repository root. It analyzes the full project and
filters findings by changed path or representative trace path, including
untracked non-ignored files. This is not changed-line analysis: an unchanged
file can have a new finding without a trace to a changed file, so keep periodic
full audits. Git is called read-only with external diff/text conversion disabled.
Diff/baseline restrict the findings considered by exit thresholds; scan errors
are never suppressed. `--min-severity` is display-only as before.

A baseline records counts of stable finding fingerprints without source snippets
or line numbers. It uses the same engine version and check selection; identical
findings are counted separately. It is not a permanent approval of a code
location. The baseline must be explicitly supplied, and creation refuses an
incomplete scan or an existing file. Preserve it as a trusted CI artifact;
do not load an attacker-controlled baseline. SARIF 2.1.0 includes locations,
confidence, severity, code flows and incomplete execution notifications; no
source-context text is embedded. Use --output FILE (exclusive UTF-8 creation)
for JSON/SARIF finding reports, especially in Windows PowerShell 5.1 where
redirection may create UTF-16. Upload to code scanning separately.
Baselines are version-specific; review and recreate older baselines for dev11, particularly IDs from the unreleased colliding range.

```python
from deadcode_suite import Analyzer, to_sarif, baseline_data, apply_baseline

analyzer = Analyzer("./project", incremental=True)
first = analyzer.run()
# Edit project files between calls.
second = analyzer.run()
print(analyzer.cache.stats())
print(to_sarif(second))
new = apply_baseline(second, baseline_data(first))
```

Incremental mode uses bounded, process-local AST, CFG, lexical-table and AST
node indexes keyed by project/path and validated against current decoded
content (SHA-256 plus equality), not timestamps. Every scan still reads the
files, invalidates removed/unreadable/changed sources, and recomputes project-wide
analysis and metadata so cross-module changes are not silently ignored.
No pickle, persisted AST or executable cache files are used.
The cache limits source text to 32 MiB/256 files by default, not total Python
heap memory. Use a new Analyzer for changed configuration; do not share
one Analyzer concurrently between threads. The default CLI scan remains stateless.

Optional persistent taint-result caching: pass --cache-dir DIR or
Analyzer(path, cache_dir=DIR). Use an explicitly trusted private directory
outside the project, never a repository-provided or restored untrusted cache.
A complete taint result is reused only when the entire discovered Python source
set, contents, runtime and engine implementation match. Any dependency source
change, addition or deletion invalidates the whole taint result. Other checks
and source parsing still run; fine-grained persistent summary reuse is not
implemented. JSON entries are bounded (16 MiB per root), checksummed and written
atomically; corruption is a cache miss. The checksum is not authentication.
On POSIX the directory must be user-owned and private; on Windows configure
private ACLs yourself. Do not share the cache: findings and paths may be sensitive.

## Environment selection

```powershell
deadcode-suite env .
deadcode-suite audit . --environment .venv
deadcode-suite env . --environment active
```

Auto-selection looks for project-local `.venv`, `venv` or `env` with
`pyvenv.cfg`. It reads Python version (venv version or uv/virtualenv version_info, rejecting conflicting fields) and `dist-info/METADATA` directly
without launching the target interpreter or importing its packages. Multiple
candidates require an explicit choice unless one matches the active interpreter.
Unsupported metadata or unreadable environments produce incomplete results.
Explicit environment paths must be within the project. Offline checks do not
model inherited system packages, egg metadata, additional paths defined by .pth,
editable import hooks or other platforms. Without a local environment, the
scanner's active interpreter is used. Use `--environment active` to override.

Filtered terminal summaries include the full severity totals and separately
report visible and hidden findings. Filtered JSON keeps the visible summary and
adds `total_summary` and `total_findings`.

## Python SDK

```python
from deadcode_suite import Analyzer, Config

report = Analyzer(
    "./project",
    checks=["code", "security", "architecture"],
    config=Config(complexity_threshold=12),
).run()

for finding in report.findings:
    print(finding.rule, finding.path, finding.line, finding.message)

print(report.to_dict()["summary"])
```

Get a graph with `Analyzer('./project', entry_points=['app:main']).graph()`, which returns a graph and scan errors. Omit `checks` to run all categories; omit `config` to read project settings.

## Configuration

Add to the target's `pyproject.toml`:

```toml
[tool.deadcode-suite]
exclude = ["generated", "vendor/*"]
ignore = ["DC302"]
complexity_threshold = 12
# Optional, used for graph / closed-world analysis:
entry_points = []
```

Exclusions match relative POSIX paths or individual names using glob matching.
Standard cache and virtual environment directories and symlinked Python files
are skipped. The scanner does not interpret `.gitignore` yet.

Exit codes: **0** no findings at or above the selected severity, **1** threshold
reached, **2** invalid input or incomplete analysis. Default threshold is high;
use `--fail-on medium` or `--fail-on never` (which still returns 2 on errors).
The JSON format includes a schema version, findings, errors and summary.

## dev9: Interprocedural Intelligence Update

- Structured CFG entry/exit for `with` and `async with`, including multiple
  managers and conservative exception suppression paths.
- Call graph may-types flow across calls, returns, local aliases and class fields;
  local class annotations are hints, not runtime guarantees.
- Selected async instance methods, directly nested functions and simple nested
  classes; bounded taint specialization for concrete argument object types.
- Shared audit/profile check selection, with legacy profile defaults preserved.
- Broken Shop strict runner: 37 TP, 0 FP, 0 FN, 12/12 negative controls and 7/7
  expected graph edges on the unchanged fixture. These are fixture-specific
  results, not a general guarantee of vulnerability detection.

See [dev9 design and limitations](docs/dev9.md).

## dev10: Performance & Analysis Depth Update

- Dependency-driven graph worklist; immutable graph-result reuse on an unchanged
  snapshot and reuse of parsed CFGs after edits.
- Process-local cache of symbolic function summaries, invalidated conservatively
  by package/import components. Incremental profile shows summary hits/misses.
- Direct lexical closure reads, weak nonlocal writes, modeled manager exit
  effects, project-class union/Optional/Annotated hints and simple isinstance
  graph narrowing.
- 314 labeled synthetic cases (169 positive, 145 negative); optional independent
  benchmark workers. Broken Shop runner compares the same audit/profile checks.
- [Design, measurements and limitations](docs/dev10.md). Parallel whole-project
  analysis, general closure lifetimes, persistent per-function caching and full
  type inference remain future work.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python -m deadcode_suite audit . --format json --fail-on never
```

- [Interactive Broken Shop fixture and ground-truth benchmark](test_broken_project/README.md) (intentionally unsafe static examples; never deploy)
- [Architecture and limitations](docs/architecture.md)
- [Rule catalog](docs/rules.md)
- [Research and naming](docs/research.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md)

Licensed under [Apache 2.0](LICENSE).

### Bandit compatibility (dev11 pre-alpha)

Native Python security checks do not require Bandit at runtime. To include broad
process-review signals equivalent in intent to Bandit B404/B603, configure:

```toml
[tool.deadcode-suite]
bandit_review = true
```

The pinned reference inventory, representative positive/negative matrix and
release criteria are in [docs/bandit-parity.md](docs/bandit-parity.md).
Representative matches do not establish full semantic, severity, or API parity.

### Experimental dev12 semantic preview

`deadcode-suite semantic . --format json` reports bounded abstract return-type
summaries without executing target code. It is an opt-in preview; the engine
version and default audit behavior remain dev11. See
[design, limitations and release criteria](docs/dev12-preview.md).

The optional [Pyright semantic reference gate](docs/pyright-parity.md) checks the
397-case native matrix against a pinned external type checker without making it
a runtime dependency.

Use `deadcode-suite semantic . --semantic-graph --format json` to correlate
abstract call observations with the independent static call graph.

### Experimental heap analysis (dev12 preview)

```sh
deadcode-suite objects . --format json
deadcode-suite objects . --semantic-budget 50000 --semantic-depth 10
```

`Analyzer(path).objects()` returns an experimental report and discovery errors.
It interprets ASTs without executing the target, allocating separate abstract
objects per call, tracking selected list/dict slots and plain-class fields,
and returning possible types, allocation sites and observed call edges.
Branch-dependent references use bounded may-alias sets and weak updates.
Unknown effects discard heap contents; resource exhaustion is reported and
the CLI returns status 2. This is a separate preview, not a replacement for
the existing semantic, CFG, taint or security checks. It is not a sound
whole-Python analysis: reflection, arbitrary descriptors, external callbacks,
exception paths, loops, dynamic imports, closure cells, custom truthiness and
correlated branch aliases are not fully modeled.

`benchmarks/object_matrix.py --strict` runs the deterministic typed-pair
regression matrix; `benchmarks/object_preview.py --strict` scores the separate
hand-labelled Broken Shop fixture. `benchmarks/astroid_parity.py --strict`
requires Astroid 4.4.1 and reports native/reference agreement and independent
expected labels; its gate protects the pinned reference and native labels,
not a claim of full Astroid parity. Astroid is not a runtime dependency.

For the broader reference comparison, run
`python benchmarks/astroid_matrix.py --strict`. It evaluates Astroid's
`infer_call_result` on all 397 existing semantic and 832 object scenarios,
normalizes coroutine body results separately, and pins the complete
normalized reference output by SHA-256. Scope: the two synthetic matrices,
not arbitrary Python programs or an equivalence guarantee.

`python benchmarks/real_sample_profile.py PATH --source-revision REVISION`
profiles object, semantic and audit commands in separate processes on a
supplied source snapshot (Linux/macOS). The sample report
`benchmarks/fin_sample-dev12.json` records 12 verified Git blob identities
from fin and per-command time/RSS. This is a limited real-code performance
smoke test without ground truth, not a correctness benchmark.
