# DeadCode

**A local software intelligence toolkit for Python projects and repositories.**

DeadCode brings code-quality signals, security heuristics, dependency metadata,
environment diagnostics and repository checks into a single read-only report.
It is an early independent project, not a distribution of the existing
[deadcode](https://pypi.org/project/deadcode/) package.

> Status: pre-alpha (`0.1.0.dev4`). Install from this repository, not from PyPI.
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
severity groups, file locations, confidence and a summary. No dashboard,
browser or separate windows are required.

```powershell
deadcode-suite audit .\broken_project
deadcode-suite audit .\broken_project --verbose --context
deadcode-suite audit .\broken_project --min-severity medium
deadcode-suite audit .\broken_project --no-animation
deadcode-suite audit .\broken_project --plain
deadcode-suite audit .\broken_project --format json > report.json
```

`--verbose` expands recommendations in interactive results. `--context` shows one neighboring line on each side from the scanned Python snapshot; it is opt-in and may reveal sensitive source. Files with a reported DC208 credential candidate have their snippets withheld. Do not share source-context output without reviewing it. `--min-severity medium` filters displayed findings, including JSON, but exit status still considers every finding. `--plain` retains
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

The graph identifies project-local module-level functions, direct calls and
function references under simple global bindings. It includes observed roots
from module-level references, decorated definitions, literal `__all__` exports
and explicit `--entry-point module:function` options (repeatable).

The optional closed-world mode replaces overlapping DC104 candidates with DC108
reachability candidates, including otherwise referenced functions in unreachable
chains. Supplying an explicit entry point on a code/audit command also enables
this mode. It is not proof of dead code; unresolved calls, external users,
framework registration, methods and nested scopes are not fully modeled.
The ordinary audit remains open-world.

## Control flow, reaching definitions and taint

```powershell
deadcode-suite flow .\project
deadcode-suite flow .\project --format json > flow.json
deadcode-suite taint .\project --context -v
deadcode-suite taint .\project --format json > taint.json
```

The statement-level CFG has entry/exit nodes, conditional edges, loop back
edges, break/continue and return/raise. Boolean literal branches are pruned.
Flow output includes reachable blocks and may-reaching definition/use links
from a bounded worklist. DC109 flags modeled unreachable statements and avoids
overlapping DC102 locations. Try/with/match bodies are opaque in this first version.

The experimental taint engine runs a may-analysis on CFGs and iterates summaries
for direct, undecorated module-level functions, including simple imported aliases.
It tracks `input()` through scalar names, assignments, merges, parameters,
returns and calls. Candidate sinks are eval/exec, os.system, literal
subprocess shell=True and pickle/dill loads. Unknown calls propagate tainted
arguments/receivers conservatively; they are not recognized sanitizers.
DC211 includes an example source-to-sink trace of locations and labels,
not raw input values. The security and audit commands include this check;
the taint command isolates it.

Example SDK:

```python
graphs, errors = Analyzer("./project").flow()
report = Analyzer("./project").taint()
for finding in report.findings:
    for step in finding.trace:
        print(step.path, step.line, step.label)
```

Scope limits are detailed in [architecture](docs/architecture.md). Findings
are hypotheses, not proof of exploitability. Trace coverage is incomplete for
dynamic dispatch, globals, nested functions, objects, exceptions, callbacks and
sanitizers. Do not equate absence of DC211 with safety.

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
