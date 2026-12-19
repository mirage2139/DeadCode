# Benchmark methodology (dev6)

The built-in synthetic corpus checks exact rule/line pairs. It intentionally
includes positive and negative samples for aliasing, independent allocations,
inheritance, nested containers, Boolean guards, SQL constraints and earlier
source/sink models. It is not a representative security benchmark.

For real projects, profile scans code, security and architecture on identical
sources, with three wall-clock repetitions and a separate allocation-measuring
run. The peak is Python allocations from tracemalloc (not RSS); elapsed time
does not include tracemalloc overhead. The optional CLI comparison includes
interpreter startup and uses separate code/security commands versus Vulture
and Bandit. Vulture uses minimum confidence 60; Bandit uses its default rules.
The tools have different detection scope and confidence/severity scales.
Counts are not ground truth and cannot be used to establish accuracy.

Reproduce:

```bash
deadcode-suite benchmark
deadcode-suite profile /path/to/project --repeat 3 --format json
python benchmarks/compare_versions.py --baseline /path/to/dev5/src /path/to/project
python benchmarks/compare_tools.py /path/to/project
```

The optional comparison requires the tools installed in the active environment;
they are not bundled with DeadCode. The baseline location must be trusted code.
The target sources are not executed. Do not compare elapsed time from different
machines or infer universal performance from these small libraries.

## Measured during dev6 development

Linux, CPython 3.12.16; three repetitions. Real source directories were the
installed CPython json standard-library package (5 Python files) and packaging
26.4 (22 Python files). No target code was imported by the analyzers. The
following development snapshot measurements precede a final small class-index
cache/empty-slot optimization; timings are indicative, not a release SLA.

| Project | dev5 median | dev6 median | dev5/dev6 Python peak MiB | Findings dev5/dev6 | Scan errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| json | 91 ms | 102 ms | 3.16 / 3.16 | 14 / 14 | 0 / 0 |
| packaging | 1,927 ms | 3,327 ms | 21.11 / 21.14 | 50 / 50 | 0 / 0 |

Optional external comparison on the same installed source directories
(Bandit 1.9.4, Vulture 2.16; wall time includes interpreter startup):

| Project | DeadCode security (count / ms) | Bandit (count / ms) | DeadCode code (count / ms) | Vulture (count / ms) |
| --- | ---: | ---: | ---: | ---: |
| json | 3 / 233 | 0 / 251 | 11 / 212 | 1 / 75 |
| packaging | 4 / 3,032 | 21 / 944 | 46 / 727 | 133 / 321 |

No reported scan errors in these runs. These are counts of different
review signals, not independently labeled true or false positives. DeadCode
dev6 is slower than dev5 on these samples; deeper data flow has a cost.
Performance and memory on large repositories still need investigation.

Final code rerun (same libraries, separate run; timing varies with host load):

| Project | dev5 median | dev6 median | dev5/dev6 Python peak MiB | Findings dev5/dev6 | Scan errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| json | 121 ms | 132 ms | 3.16 / 3.16 | 14 / 14 | 0 / 0 |
| packaging | 2,269 ms | 3,623 ms | 21.11 / 21.15 | 50 / 50 | 0 / 0 |

The final run confirms the runtime regression, especially on packaging.
The two samples do not demonstrate scalability to large repositories.

## Dev7 scalability measurements

Linux / CPython 3.12.16; same-input code/security/architecture scans with
no target imports or execution. Single cold timing runs for large targets;
no memory instrumentation in these measurements to avoid tracemalloc
overhead. Compare approximate wall times, not an SLA.

| Public corpus | Python files | dev6 cold | dev7 cold (development) | Findings dev6/dev7 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| pip 26.3 internal package | 155 | 6.91 s | 2.66 s | 255 / 255 | 0 / 0 |

Final dev7 incremental-profile rerun on pip: 2.04 s cold, 1.32 s warm,
155/155 cache hits in the second pass, 134,623 AST nodes. Full global analysis
still runs on warm passes. The stage profile is process-local and memory
was not measured in that run. Timing conditions varied between runs;
finding counts are not independently validated ground truth.

A separate private real-world project was also scanned from a verified
Python-source snapshot; private source, paths, findings and repository
metadata are intentionally not included in this public report.

Dev7 synthetic suite: 26 labeled scenarios, 17 expected positive rule/line
pairs and zero mismatches in the local run. Additional regressions cover
cache invalidation (including same mtime), inter-file changes, Git diff,
baseline multiplicity, SARIF, long call chains and static C3 resolution.


## Dev8 precision regression and comparison

122 curated cases (73 expected positive rule/line pairs, 0 unexpected and
0 missed pairs in this corpus). The matrix exercises eight sink contracts
across ten distinct positive/negative data flows, plus focused fixtures for
callbacks, local imports, call-site allocations, framework request inputs and
short-circuit paths. Counts are not measured real-world precision/recall.

The public pip 26.3 internal package (155 scanned files) was also compared
with Bandit 1.9.4 (238 findings, 1.76 s), Vulture 2.16 (86 findings, 1.50 s,
min confidence 60), and Ruff 0.17.8 (193 findings, 0.09 s, isolated defaults).
These are separate tools with different checks and file selection, single
wall-clock runs; count and time alone cannot rank analyzer accuracy.
A private verified Python-source snapshot was compared separately; no private
source, findings, identifying metadata or metrics are published here.


Same-input timing-only runs (Linux, CPython 3.12.16; one scan per
condition, no tracemalloc; code/security/architecture):
    
| Public corpus | dev7 cold | dev8 disk-cache cold | dev8 disk-cache hit | Findings dev7/dev8 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| pip 26.3 internal | 1.95 s | 2.29 s | 1.25 s | 255 / 241 | 0 / 0 |

Cold performance is not universally improved. A cache-hit report equals the
cold report on the measured snapshot. The lower finding count is consistent
with changed lexical/architecture heuristics, not a validated accuracy claim.
Warm timing includes fresh parsing and non-taint checks; no general cross-file
summary reuse is claimed. Private project measurements remain private.

## Competitive benchmark (dev10)

See [reproducible competitive benchmark](../benchmarks/competitive/README.md) and [measured report](../benchmarks/competitive/REPORT.md). It maps common rules to frozen labeled sites and separates real-source timing from accuracy.
