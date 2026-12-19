# Competitive benchmark (DeadCode dev10)

This is a measurement harness, not a new analysis engine. It does not execute
the fixture programs or import scanned modules.

## Reproduce

Use a fresh Python 3.12 environment (Node.js is needed for Pyright). Install
optional benchmark tools locally; they are not DeadCode runtime dependencies.

```sh
python -m venv .benchmark-venv
# Activate it using your platform's normal command.
python -m pip install -e .
python -m pip install -r benchmarks/competitive/requirements.txt
python -m unittest discover -s benchmarks/competitive -p 'test_*.py'
python benchmarks/competitive/run.py --output competitive-local.json --repeat 3
```

For the real-source run, check out the projects and exact revisions listed in
[the report](REPORT.md). Then, for example:

```sh
python benchmarks/competitive/run.py --project deadcode=src --project click=../click --project requests=../requests --repeat 3 --output competitive-local.json
```

On PowerShell the same commands work on one line. For a private checkout add
`--project fin=C:\path\to\fin` and keep the result local. Do not publish private
source, raw diagnostics or private manifest hashes without permission.
The runner copies eligible Python files to a temporary directory, preserving
relative paths and bytes but deliberately omitting project configs, dependencies,
non-Python files, hidden directories, common build/venv dirs and symlinks.
Source selection and aggregate manifest are identical for the tools. Tools may
still have built-in exclusions, size limits or different language coverage.
The public JSON report records exact Python file counts and manifest SHA-256.

Options: `--tools deadcode,ruff,bandit`, `--skip-corpus`, `--timeout 90`
(seconds per invocation), `--repeat 3`. Output is overwritten with aggregate
results after each tool finishes. Prefer a new output file and an idle machine.
Install CodeQL CLI and the Python query pack separately if licensed/available;
`--codeql-suite` accepts a local suite. Extraction is timed separately from
query execution. The CodeQL route is unverified in this environment.

## Scoring and measurement

- The ground truth is frozen in `corpus.py` and `ground_truth.json` (68 independent
  positive/negative sites, ten categories). Generate the source without label
  comments with `python benchmarks/competitive/corpus.py path-to-new-directory`.
  It is intentionally small, hand-authored and not an independent third-party corpus.
- Normalize by category, relative path and exact anchor line; duplicate
  diagnostics of the same category at a site count once. Only supported
  categories are scored against their labeled cases. Other matches are recorded
  as off-anchor, not presumed false positives. A positive detection label means
  the scoped signal, **not** an exploitable vulnerability. No labels are assigned
  to real projects.
- Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN).
  Undefined denominators yield null. Comparing micro-F1 over different scopes
  is not a rank; compare shared categories. See the exact rule mapping in
  `run.py`. Semgrep uses local custom rules, not its remote registry or Pro.
- The first CLI invocation uses a fresh temporary snapshot and empty dedicated
  DeadCode and Ruff caches. The next two invoke fresh processes on the same
  snapshot and reuse any persistent caches; no OS page cache is flushed.
  Peak RSS is the sum of sampled process-tree resident memory (5 ms interval),
  not unique memory or tracemalloc. Shared pages may be double-counted, short
  peaks missed; wall times include startup, parsing and output. All tests are
  sequential within a runner; avoid running other workloads for stable timings.
- Missing tool, incomplete parse/scan, timeout, invalid output and changed
  normalized findings are distinct statuses, never zero findings. No target
  code is run. CodeQL database extraction needs a separately installed tool
  and query pack and is not included in comparison of query-only timing.
- DeadCode runs `code,security` (including taint and extra rules); Ruff/Bandit/
  Pylint run explicit rule IDs; Vulture has its default breadth at confidence
  60; Pyright uses type checking off with three diagnostics explicitly enabled.
  Semgrep uses the six local rules. Counts and durations therefore describe the
  configured invocation, not identical algorithms or full product capability.
