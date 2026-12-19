# GhostTrace: opt-in line evidence (dev14 preview)

GhostTrace reads already-collected **first-party** line coverage. It doesn't attach
to processes, run a test command, import the project, discover source files, or
make network requests. Its separate snapshot mode reads only explicitly
selected files. Ordinary FlowTrellis scans are unchanged.

Point it at a trusted, local [coverage.py JSON export](https://coverage.readthedocs.io/en/latest/commands/cmd_json.html)
from an authorized run:

```sh
flowtrellis ghosttrace --coverage-json artifacts/coverage.json
```

This returns file-level counts of observed, reported missing and excluded lines.
The `--coverage` option also accepts a local first-party LCOV line export; see
[LCOV support](#import-a-first-party-lcov-export) below.
To annotate locations in an **existing** FlowTrellis schema 1 findings report:

```sh
flowtrellis ghosttrace --coverage-json artifacts/coverage.json \
  --findings-json artifacts/static.json --same-checkout
```

Use the join only if both exports describe **the same repository root, checkout
and working-tree contents**. coverage.py does not supply source-content hashes in
this export. Identical paths and line numbers do not establish revision identity;
stale or unrelated reports can match by accident. The result explicitly labels
alignment as caller-asserted and records SHA-256 digests of the two input
artifacts for repeatability, not source verification.

| Evidence for the finding's line | Meaning |
| --- | --- |
| `observed` | The artifact reported this line executed in this workload. |
| `not_observed_in_run` | The artifact explicitly marked the line missing in this workload. |
| `unknown` | File/line absent from the report, or measurement was excluded. |

Executing a definition, decorator or multi-operation line does not prove a function
body, branch, sink or vulnerability was reached. Missing evidence is **not dead code**.
The join retains every static finding by original zero-based index, including
duplicate locations, and carries the static report's completeness flag. It never
changes severity, dismisses findings or prints their messages. The original
report remains the authority for the finding and its details.

**Scope and limits.** Supports line arrays in coverage.py JSON formats 2 and 3
and the bounded LCOV subset described below; other formats fail closed. Paths must be repository-relative, case-sensitive
and use canonical components; Windows separators are normalized and collisions
rejected. Only `.py` coverage entries are supported. Executed/excluded overlap
is treated as excluded; repeated line numbers contribute once. No branch,
call-stack, process, function, context, environment or local-variable data is
emitted. Paths and rule IDs do appear, so share output only with its intended
audience. Use trusted local directories and ordinary, non-symlink artifacts.

Each input is at most 4 MiB; maximum 4,096 coverage files, 200,000 imported
line references (duplicates count toward this bound) and 25,000 static findings.
Malformed, contradictory, ambiguous and over-limit inputs return status 2
without a partial report. Success (0) means valid evidence **not** healthy code.
JSON goes to stdout; the command never writes or overwrites artifacts.
The Python entry point is `flowtrellis.ghosttrace.summarize(coverage_json,
findings_json=None, *, same_checkout=False)`. This slice is not a dev14 release
or a live tracer.

## Bind two artifacts to selected source bytes

Prefer paired snapshots when producing new reports. On a platform with
directory-relative no-follow opens (e.g. Linux or macOS), use the actual
checkout path, not a symlink. Capture a snapshot **with each artifact, in an
unchanging first-party checkout**:

```sh
flowtrellis ghosttrace --snapshot-coverage artifacts/coverage.json \
  --source-root "$(pwd -P)" --source src/example.py > artifacts/coverage.sources.json
flowtrellis ghosttrace --snapshot-findings artifacts/static.json \
  --source-root "$(pwd -P)" --source src/example.py > artifacts/static.sources.json

flowtrellis ghosttrace --coverage-json artifacts/coverage.json \
  --findings-json artifacts/static.json \
  --coverage-manifest artifacts/coverage.sources.json \
  --findings-manifest artifacts/static.sources.json
```

Repeat `--source` to select more files. The snapshot records the SHA-256 of the
exact artifact and raw bytes of each explicitly named source. GhostTrace never
opens a filename supplied by an input JSON document. During the join it checks
both artifact digests and compares source digests by canonical relative path.
Changed or unsnapshotted files stay in the results with `unknown` line evidence;
`--same-checkout` cannot be used to bypass a partial or mismatched snapshot pair.
The original artifact counts remain descriptions of the original run.

A snapshot is **not** a signature, a Git commit assertion or proof that
coverage was collected against those bytes. Generating a snapshot later on an
unrelated checkout is not valid provenance. Capture trusted artifacts with their
sources before any edits or checkout changes; the byte checks distinguish
paired snapshots only within that workflow. Snapshot creation accepts regular
non-hardlinked Python files under an explicit root, refuses symlinks in path
components, and fails closed where the required descriptor-relative operations
are unavailable. Limits per snapshot: 4,096 non-hidden `.py` paths with at most
32 components, 2 MiB per file, 32 MiB of source bytes total, and 4 MiB of output
JSON. A multi-file snapshot is not atomic; keep the tree unchanged during
capture. Once captured, snapshots can be imported and compared without the
checkout, including on Windows.

## Compare two captured workloads

Prepare a separate coverage export and source snapshot for each workload. Compare
them without executing either workload again:

```sh
flowtrellis ghosttrace --coverage-json artifacts/current.json \
  --coverage-manifest artifacts/current.sources.json \
  --baseline-coverage artifacts/baseline.json \
  --baseline-manifest artifacts/baseline.sources.json
```

A line appears as `newly_observed` or `no_longer_observed` only when both
reports measured it and explicitly disagree, and only when its file's
snapshotted source bytes match. Excluded and unreported lines stay unknown.
Files absent from either run, changed, or not captured on both sides are listed
with a reason instead of a line comparison. A loss is evidence of a coverage
difference, not proof of dead code or a bug; workloads and instrumentation may
differ. The report lists up to 10,000 changed locations (ordered by path and
line), preserving exact per-file counts and recording whether details were
truncated. The SDK equivalents are `capture_snapshot` and `compare_runs`;
`summarize` accepts `coverage_manifest` and `findings_manifest` for the
paired static join.

## Inspect line coverage across several workloads

To find gaps in a test plan, pass two to eight **existing** JSON or LCOV
coverage exports, each with its own bound snapshot. For example, compare CLI smoke tests,
integration tests and a scheduled job:

```sh
flowtrellis ghosttrace \
  --workload cli.json cli.sources.json \
  --workload integration.json integration.sources.json \
  --workload job.json job.sources.json
```

Files must appear in every export **and** have matching captured source bytes
before their line counts can be compared. Otherwise their status explains why
counts are unavailable. For eligible files, each reported line is classified
once: observed in all runs, observed in some (explicitly missing in every
other run), missing in all, or unknown. An excluded or unreported line in
even one run makes the comparison unknown. Lines absent from every export
have no evidence at all and are not listed.

For mixed or consistently missing lines the matrix returns up to 10,000
details including the one-based input run numbers that observed each line;
counts are exact even after truncation. No workload names, test contexts,
source text, local paths to artifacts, or static finding details are emitted.
Project-relative source paths from the coverage artifacts remain visible.
The normal file (4,096) and raw line-reference (200,000) budgets apply **in
total** across these coverage inputs. Exact duplicate artifact bytes are
rejected rather than counting a copied run twice. Different artifact digests
do not establish that the workloads were independent. This output describes
the supplied measurements, never that a missing line is dead or safe.

SDK: `flowtrellis.ghosttrace.workload_matrix([(coverage_path, manifest_path), ...])`.
This mode adds no collector, never executes inputs and does not change scans.

Interoperability smoke check: three coverage.py 7.10.7 JSON exports from
distinct paths through the same local test program produced six lines observed
in all workloads, five observed in some, and one explicitly missing in all.
The matrix reported the expected workload numbers for each conditional return.
This validates the import path for coverage.py, not a second tracing backend.

## Import a first-party LCOV export

GhostTrace accepts line data from existing UTF-8
[LCOV tracefiles](https://github.com/linux-test-project/lcov/blob/master/docs/man/geninfo.rst#tracefile-format),
including those created by [coverage.py's LCOV exporter](https://coverage.readthedocs.io/en/latest/commands/cmd_lcov.html):

```sh
flowtrellis ghosttrace --coverage artifacts/coverage.lcov
```

Source file (`SF`) names must already be relative to the repository root,
not absolute paths or guessed basenames. Only `.py` sections are accepted.
Each normalized path may occur in just one complete `end_of_record` section.
Export separately if a tracefile combines independent test runs with duplicate
file sections. Each measured line (`DA`) may occur only once in its section.
A positive hit count means observed; an explicit zero means reported missing.
An absent line is unknown: LCOV does not report exclusions as a separate
line set, so its per-file `excluded` count is null rather than zero. LCOV
file totals, if supplied, must agree with the explicit line records.

The result records `coverage.format: "lcov"`; JSON runs retain their existing
numeric format identifier. The same snapshot, alignment, comparison and
workload options work with mixed JSON and LCOV inputs. Use `--coverage` for a
current LCOV input; the existing `--coverage-json` flag remains JSON-only.
Snapshot capture uses the original artifact bytes. LCOV test labels, line
checksums, version fields, and branch/function counters neither appear in output
nor establish measured lines or source identity. Files that are only
mentioned in the tracefile are not opened. These are passive artifact imports,
not collection or validation of a runtime event.
