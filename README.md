# DeadCode

**A local software intelligence toolkit for Python projects and repositories.**

DeadCode brings code-quality signals, security heuristics, dependency metadata,
environment diagnostics and repository checks into a single read-only report.
It is an early independent project, not a distribution of the existing
[deadcode](https://pypi.org/project/deadcode/) package.

> Status: pre-alpha (`0.1.0.dev7`). Install from this repository, not from PyPI.
> Findings are review candidates, not proof of vulnerabilities or dead code.

## Quick start

Requires Python 3.11+.

```bash
git clone https://github.com/mirage2139/DeadCode.git
cd DeadCode
python -m pip install .
deadcode-suite audit .
deadcode-suite security . --format json
deadcode-suite architecture .
```

The distribution, CLI and import names are deliberately distinct from the existing
PyPI project: `deadcode-suite`, `deadcode-suite`, and `deadcode_suite`.
The distribution name is provisional; nothing has been published to PyPI.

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
cleanup routes for normal and abrupt completion. With, match and exception groups
remain opaque. DC109 flags modeled unreachable statements and avoids overlapping
DC102 locations. Default flow text places labeled edges beside source-ordered
blocks and class-qualified scope names; `-v` expands reaching definition/use links, while `--plain` retains
the detailed text layout. Block IDs are graph-local and can change between versions.

The experimental may-taint engine models selected sources, sinks and transformations:

- Sources: builtin input, os.getenv, os.environ, sys.argv and selected
  Flask request attributes/methods, using unambiguous global imports.
- Sinks: eval/exec, os.system, literal subprocess shell=True, pickle/dill loads
  (DC211), possible SQL execution through execute/executemany/executescript
  (DC212), and selected file path operations (DC213).
- Direct module-level functions and selected project-local instance methods,
  including constructor fields, local object aliases, static C3 lookup for known project-local bases,
  and weak allocation-site heap updates. Direct function summaries carry selected returned references
  and parameter-field effects; aliases and factory-returned objects are modeled within the supported subset. Known list/tuple/dict slots and
  nested reads/writes are tracked, with wildcard slots for unknown indices.
- Boolean constant propagation and branch-edge refinement for modeled Boolean
  facts. This does not solve general path predicates.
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
Traces contain locations and labels, not raw input values. The security/audit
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
mutation, nested functions, exception matching, arbitrary sanitizer contracts and
framework behavior are not fully modeled. Absence of findings is not assurance.

`report.correlated()` returns tuples of related findings for display; it does not
remove or merge raw evidence. Each grouping is location- and rule-family-based,
not a proven shared root cause.

## Synthetic benchmarks

```powershell
deadcode-suite benchmark
deadcode-suite benchmark --format json
```

The built-in corpus scans temporary synthetic snippets without executing them
or writing into a target repository. It compares labeled rule/line pairs and
reports per-case duration, true positives, false positives, false negatives
and errors. A failed expectation returns exit 1. This small, curated corpus
is a regression check, not an estimate of real-world precision or recall.

## Real-project profiling and comparison

```powershell
deadcode-suite profile . --repeat 3
deadcode-suite profile . --repeat 3 --format json
deadcode-suite profile . --repeat 3 --incremental --timing-only
```

Profile reports median wall time across repeated code/security/architecture scans,
stage medians, percentages, AST node count, throughput and a separate tracemalloc peak (Python allocations, not process RSS). Use --timing-only to skip memory instrumentation. Incremental profiling keeps a process-local cache and reports the last timed pass cache statistics.
It never imports target code. For same-input release comparisons use
`benchmarks/compare_versions.py --baseline PATH_TO_BASELINE_SRC PROJECT` with trusted
DeadCode source directories. Optional `benchmarks/compare_tools.py PROJECT`
compares separate security/code CLI runs with installed Bandit and Vulture; those
tools are not DeadCode runtime dependencies. Different rule sets mean finding
counts cannot establish precision, recall or superiority. See
[benchmark notes](docs/benchmarks.md) for measured examples and limitations.

## Incremental SDK, Git diff, baselines and SARIF

```powershell
deadcode-suite audit . --diff HEAD
deadcode-suite audit . --write-baseline deadcode-baseline.json --fail-on never
deadcode-suite audit . --baseline deadcode-baseline.json
deadcode-suite security . --format sarif > deadcode.sarif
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
source-context text is embedded. Upload to code scanning separately.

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
No pickle, persisted AST, executable cache files or cross-process cache is used.
The cache limits source text to 32 MiB/256 files by default, not total Python
heap memory. Use a new Analyzer for changed configuration; do not share
one Analyzer concurrently between threads. The default CLI scan remains stateless.

## Environment selection

```powershell
deadcode-suite env .
deadcode-suite audit . --environment .venv
deadcode-suite env . --environment active
```

Auto-selection looks for project-local `.venv`, `venv` or `env` with
`pyvenv.cfg`. It reads Python version and `dist-info/METADATA` directly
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

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python -m deadcode_suite audit . --format json --fail-on never
```

- [Architecture and limitations](docs/architecture.md)
- [Rule catalog](docs/rules.md)
- [Research and naming](docs/research.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md)

Licensed under [Apache 2.0](LICENSE).
