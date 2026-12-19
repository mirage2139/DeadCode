# GhostTrace: opt-in line evidence (dev14 preview)

GhostTrace reads already-collected **first-party** line coverage. It doesn't attach
to processes, run a test command, import the project, discover source files, or
make network requests. Ordinary FlowTrellis scans are unchanged.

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
