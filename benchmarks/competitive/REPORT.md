# DeadCode 0.1.0.dev10 — competitive benchmark

Measured against main commit `b77a9dbb11d2fecccf30af2b7aad6a1961a9a7f2`.
No analyzer implementation, rule, threshold, or ground-truth expectation was
changed to improve its result. Benchmark fixture identifiers were made neutral
and unique to prevent accidental cross-file name collisions or linter dummy-name
conventions; the final frozen corpus and all reported corpus results use that
version. Measurements are from Linux, CPython 3.12.16 on an AMD EPYC 9V74
host with 9 visible logical CPUs; this is not a Windows or dedicated bare-metal run.
The private-snapshot and public runs partly overlapped, so timings are indicative
and potentially affected by contention. Re-run sequentially on an idle host
before claiming small speed differences.

## Inputs and comparison policy

- Independent corpus: 68 hand-authored labeled sites, 34 positive and 34 negative,
  across ten categories. Each case is a separate file. This is intentionally a
  small diagnostic corpus, not a population-wide test of real vulnerabilities.
  Exact locations and expected outcomes are in `ground_truth.json`.
- DeadCode source: `src` at the commit above.
- Click: [656c391b60c93f2cb052967f7e9c66a8d678900d](https://github.com/pallets/click/tree/656c391b60c93f2cb052967f7e9c66a8d678900d).
- Requests: [76dfda3dbbe33933fa68700320ad889a3b97aa6a](https://github.com/psf/requests/tree/76dfda3dbbe33933fa68700320ad889a3b97aa6a).
- The private fin repository was accessible through metadata but a current clone
  could not be authenticated. An existing partial private snapshot was tested
  separately; its timings and manifest are deliberately excluded from this public
  artifact, and cannot be generalized to the current full repository.

See [reproduction and measurement protocol](README.md). Every scanner receives the same
snapshot of Python source, without project-specific configuration. The recorded
values are end-to-end CLI wall time and sampled process-tree peak RSS in MiB.
First run starts with empty tool-specific caches; repeat median uses two
additional processes. OS page cache is not purged. The number of selected
diagnostic sites on real repositories is descriptive, not TP/FP or quality.
The machine and installed dependencies are not production configurations.

Rule intent matters: the eval-call case includes literal eval because the
diagnostic is syntactic, while its taint counterpart requires a particular
source-to-sink flow. Ruff/Pylint do not necessarily warn on a bare re-raise
handler; the benchmark labels it as a bare handler, so that policy difference
appears as a miss, not proof of a defect. Bandit and Pylint lacked one eval alias
detection on this corpus. Semgrep OSS uses explicitly written local rules, not
Semgrep's cloud/Pro models; its taint results cannot characterize the commercial
engine. Pyright is configured for unused-import/local/unreachable signals only,
not its normal type-checking task. Vulture is not expected to find security
issues. Unlabeled diagnoses (including generic eval findings in the taint cases)
are off-anchor and not asserted to be false positives. CodeQL executable was
not present; its optional adapter needs a separate installed CLI and Python suite.

The primary limitations are narrow corpus size, exact-line matching, no independent
external annotation, non-equivalent rule semantics and real-repository findings
without manual review. A 100% measured score is **not** a production detection
guarantee. For the next iteration use a larger external labeled benchmark with
cross-file flow, dynamic dispatch, framework-specific sinks, sanitizer bypasses
and realistic negative controls. Benchmark both cold and warm runs with
identical CPU allocation; consider separate matched-rule timing modes where
possible. Ruff is an especially strong baseline for local syntax/lint performance;
DeadCode's whole-project graph and data-flow cost is noticeably higher.

## Tool versions

- deadcode: 0.1.0.dev10
- ruff: 0.17.8
- vulture: 2.16
- bandit: 1.9.4
- pylint: 4.2.0
- pyright: 1.1.414
- semgrep: 1.190.0
- codeql: unavailable

## Labeled corpus — each tool's declared scope (not a leaderboard)

| Tool | Sites | TP | FP | FN | TN | Precision | Recall | F1 | Off-anchor |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| deadcode | 68 | 34 | 0 | 0 | 34 | 100.0% | 100.0% | 100.0% | 12 |
| ruff | 49 | 23 | 0 | 1 | 25 | 100.0% | 95.8% | 97.9% | 12 |
| vulture | 20 | 10 | 0 | 0 | 10 | 100.0% | 100.0% | 100.0% | 0 |
| bandit | 30 | 14 | 0 | 1 | 15 | 100.0% | 93.3% | 96.6% | 12 |
| pylint | 32 | 14 | 0 | 2 | 16 | 100.0% | 87.5% | 93.3% | 12 |
| pyright | 20 | 10 | 0 | 0 | 10 | 100.0% | 100.0% | 100.0% | 0 |
| semgrep | 42 | 18 | 1 | 3 | 20 | 94.7% | 85.7% | 90.0% | 12 |
| codeql | unavailable | — | — | — | — | — | — | — | — |

### Per-category results (TP/FP/FN/TN)

| Category | deadcode | ruff | vulture | bandit | pylint | pyright | semgrep |
|---|---:|---:|---:|---:|---:|---:|---:|
| bare_except | 3/0/0/3 | 2/0/1/3 | — | — | 2/0/1/3 | — | — |
| eval_call | 3/0/0/3 | 3/0/0/3 | — | 2/0/1/3 | 2/0/1/3 | — | 3/0/0/3 |
| pickle_load | 3/0/0/3 | 3/0/0/3 | — | 3/0/0/3 | — | — | 3/0/0/3 |
| shell_true | 3/0/0/3 | 3/0/0/3 | — | 3/0/0/3 | — | — | 3/0/0/3 |
| stdin_eval_flow | 6/0/0/6 | — | — | — | — | — | 3/1/3/5 |
| tls_disabled | 3/0/0/3 | 3/0/0/3 | — | 3/0/0/3 | — | — | 3/0/0/3 |
| unreachable | 4/0/0/3 | — | 4/0/0/3 | — | 4/0/0/3 | 4/0/0/3 | — |
| unused_import | 3/0/0/4 | 3/0/0/4 | 3/0/0/4 | — | 3/0/0/4 | 3/0/0/4 | — |
| unused_local | 3/0/0/3 | 3/0/0/3 | 3/0/0/3 | — | 3/0/0/3 | 3/0/0/3 | — |
| weak_hash | 3/0/0/3 | 3/0/0/3 | — | 3/0/0/3 | — | — | 3/0/0/3 |

### Pairwise F1 over the exact same labeled categories

| Competitor | Common sites | DeadCode F1 | Competitor F1 |
|---|---:|---:|---:|
| ruff | 49 | 100.0% | 97.9% |
| vulture | 20 | 100.0% | 100.0% |
| bandit | 30 | 100.0% | 96.6% |
| pylint | 32 | 100.0% | 93.3% |
| pyright | 20 | 100.0% | 100.0% |
| semgrep | 42 | 100.0% | 90.0% |

## Process timing and RSS (not accuracy on real repositories)

### independent: 68 Python files, 210 physical lines

| Tool | First ms | Repeat median ms | First peak MiB | Repeat max peak MiB | Scoped diagnostic sites |
|---|---:|---:|---:|---:|---:|
| deadcode | 210.86 | 221.06 | 19.41 | 19.27 | 46 |
| ruff | 44.44 | 39.94 | 10.96 | 13.16 | 35 |
| vulture | 71.15 | 69.79 | 10.94 | 10.94 | 10 |
| bandit | 301.01 | 190.45 | 22.92 | 22.82 | 26 |
| pylint | 2473.55 | 2535.86 | 67.93 | 68.83 | 26 |
| pyright | 1384.86 | 1261.94 | 216.65 | 218.84 | 10 |
| semgrep | 2199.79 | 2163.48 | 305.46 | 308.15 | 31 |
| codeql | unavailable | — | — | — | — |

### deadcode: 31 Python files, 4212 physical lines

| Tool | First ms | Repeat median ms | First peak MiB | Repeat max peak MiB | Scoped diagnostic sites |
|---|---:|---:|---:|---:|---:|
| deadcode | 4113.22 | 579.96 | 35.30 | 34.75 | 0 |
| ruff | 38.03 | 27.73 | 19.52 | 10.19 | 0 |
| vulture | 190.99 | 198.40 | 14.58 | 14.73 | 0 |
| bandit | 626.11 | 531.13 | 32.62 | 33.74 | 0 |
| pylint | 6241.16 | 6221.56 | 117.11 | 117.13 | 0 |
| pyright | 4245.72 | 5235.86 | 417.49 | 417.75 | 6 |
| semgrep | 2226.06 | 2315.64 | 316.24 | 315.61 | 0 |
| codeql | unavailable | — | — | — | — |

### click: 91 Python files, 30712 physical lines

| Tool | First ms | Repeat median ms | First peak MiB | Repeat max peak MiB | Scoped diagnostic sites |
|---|---:|---:|---:|---:|---:|
| deadcode | 3013.90 | 1990.03 | 75.96 | 74.80 | 6 |
| ruff | 39.36 | 29.99 | 25.36 | 12.47 | 2 |
| vulture | 687.96 | 689.17 | 23.56 | 24.58 | 62 |
| bandit | 1540.08 | 1616.34 | 56.53 | 56.54 | 2 |
| pylint | 14600.96 | 13495.07 | 173.35 | 173.34 | 5 |
| pyright | 5769.62 | 5318.86 | 458.97 | 463.63 | 25 |
| semgrep | 2006.90 | 1986.01 | 319.02 | 318.58 | 0 |
| codeql | unavailable | — | — | — | — |

### requests: 37 Python files, 12032 physical lines

| Tool | First ms | Repeat median ms | First peak MiB | Repeat max peak MiB | Scoped diagnostic sites |
|---|---:|---:|---:|---:|---:|
| deadcode | 966.25 | 592.09 | 43.79 | 43.80 | 22 |
| ruff | 32.37 | 33.42 | 23.33 | 20.09 | 40 |
| vulture | 221.16 | 231.99 | 19.80 | 20.79 | 49 |
| bandit | 537.55 | 577.59 | 37.30 | 38.13 | 7 |
| pylint | 9045.71 | 9749.81 | 161.57 | 161.71 | 19 |
| pyright | 3909.22 | 3318.74 | 405.42 | 423.76 | 21 |
| semgrep | 1793.43 | 1853.08 | 312.31 | 312.00 | 3 |
| codeql | unavailable | — | — | — | — |

## Interpretation

DeadCode matched every labeled site in this small corpus, including the six
positive and six negative stdin-to-eval cases. In the same taint slice the
custom Semgrep OSS rules matched three positives, missed three, and raised one
negative case. This is evidence for the tested models only. Vulture and Pyright
equaled DeadCode on their shared unused/unreachable cases; Ruff and Bandit
excel at fast targeted checks. The cold run of DeadCode on its own source was
substantially slower than its repeat, consistent with reuse of its persistent
taint cache, although this experiment does not isolate cache effects from system
noise. Consider profiling persistent-cache cold misses on larger repositories
before optimizing any specific engine component.

Validation: 146 existing project unit tests and three benchmark-harness tests
passed. The optional CodeQL adapter was not exercised. Raw per-run public data:
[results-dev10.json](results-dev10.json).
