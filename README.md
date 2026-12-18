# DeadCode

**A local software intelligence toolkit for Python projects and repositories.**

DeadCode brings code-quality signals, security heuristics, dependency metadata,
environment diagnostics and repository checks into a single read-only report.
It is an early independent project, not a distribution of the existing
[deadcode](https://pypi.org/project/deadcode/) package.

> Status: pre-alpha (`0.1.0.dev2`). Install from this repository, not from PyPI.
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
| `security` | Dynamic execution, shell subprocess calls, risky deserialization, legacy hashes, bare except, disabled TLS verification, dynamic query construction and possible hardcoded credentials |
| `architecture` | Potential cycles between identifiable local Python modules |
| `dependencies` | Duplicate and unconstrained direct dependency declarations |
| `env` | Compare declared Python and direct package versions with the scanner's active interpreter |
| `repo` | Presence of conventional README, license, gitignore and test locations |
| `audit`, `scan` | All six categories in one report |

All checks operate locally. The scanner does not import, execute or modify the
target's Python code, install its dependencies or send source to a service.
It does not provide CVE detection, a resolved call graph, taint analysis, program tracing or a
production-readiness certification.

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

Omit `checks` to run all categories; omit `config` to read project settings.

## Configuration

Add to the target's `pyproject.toml`:

```toml
[tool.deadcode-suite]
exclude = ["generated", "vendor/*"]
ignore = ["DC302"]
complexity_threshold = 12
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
