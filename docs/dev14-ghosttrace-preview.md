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
| `observed` | coverage.py reported this line executed in this workload. |
| `not_observed_in_run` | coverage.py explicitly marked the line missing in this workload. |
| `unknown` | File/line absent from the report, or measurement was excluded. |

Executing a definition, decorator or multi-operation line does not prove a function
body, branch, sink or vulnerability was reached. Missing evidence is **not dead code**.
The join retains every static finding by original zero-based index, including
duplicate locations, and carries the static report's completeness flag. It never
changes severity, dismisses findings or prints their messages. The original
report remains the authority for the finding and its details.

**Scope and limits.** Supports the line arrays in coverage.py JSON formats 2 and
3; other formats fail closed. Paths must be repository-relative, case-sensitive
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
