# Verify dev12–dev14 claims locally

Run from a trusted checkout, using Python 3.11+ with FlowTrellis's package
dependencies installed. The checker uses the source under that checkout, not a
previously installed FlowTrellis version. It runs only repository-owned
verification commands and does not execute or import the analyzed target,
download source, call hosted CI, change Git, bump the package version or release
anything.

```sh
python benchmarks/milestone_gate.py
python benchmarks/milestone_gate.py --milestone dev12 --astroid
python benchmarks/milestone_gate.py --milestone dev13 --require release
```

For a local-only gate on Windows, macOS or Linux, run
`python benchmarks/milestone_gate.py --local-ci`. This adds the full unit suite,
offline self-audit, Broken Shop and registry checks on the active interpreter.
It neither starts GitHub Actions nor claims verification of other interpreters.
Use `--astroid` for the pinned reference comparisons in the same local run.

The independent Astroid comparisons require installing `astroid==4.4.1` in
that interpreter beforehand. Add `--cpython-source /path/to/Lib/colorsys.py` to
the second command to measure the v3.12.0 CPython fixture; its exact bytes must
match the committed digest. The checkout needs no Click/boltons installation.
The checker never downloads optional reference material.

## What the scoped verdict means

- **dev12:** checks the numerical floors for suite inventory and labeled
  synthetic cases, rechecks native semantic/object labels, and runs behavioral
  controls for abstention, false claims and source-located dead-code findings.
  Inventory counts discovered tests and generated cases, not tests run by
  this command or independent repositories. With `--astroid`, it additionally
  runs the pinned inference and matrix scripts and rechecks the digest-pinned
  Click/boltons comparison. An exact reproduction may include reference
  disagreements or unknowns. It does not claim complete parity.
- **dev13:** exercises cycle/location, coupling, explicit-root and boundary
  policy regressions, and runs the committed boundary policy against
  FlowTrellis's own source tree. Root-based reachability is only a candidate
  signal; a clean policy result is not proof of no dynamic paths.
- **dev14:** exercises coverage artifact validation, snapshots, existing
  findings joins and workload comparison. These tests are primarily synthetic
  input oracles, not a second tracer or new interoperability run. Unsupported
  platform cases can skip, and the report gives counts. No target runs or
  coverage collection are started by this checker.

JSON identifies the checkout and whether Git reported a clean working tree;
when Git evidence is unavailable, the value is explicitly unknown. Every
check is named and includes a command to rerun for its detailed output.
Unrequested comparisons are separate from passed checks. Exit `0` means the
requested scoped preview commands passed; `1` means a check failed or a
requested release verdict is blocked; `2` means an invocation/preflight error
or a requested check could not run. A selected preview is allowed to pass
when other checks were not requested; a command with every test skipped does
not pass.

## Release prerequisites remain separate

For evidence tied to a specific checkout, add `--candidate <full-commit-id>`.
The command stops if the worktree is dirty, on a different commit, or has
Git index flags that can hide tracked changes. It verifies the checkout again
after the requested checks; this still does not approve any release.

Release mode is deliberately fail-closed while the current roadmap
prerequisites remain unverified. It has no self-approval flag or waiver. The
report does not consider a committed baseline (even a fresh baseline), a
test-count floor, or a previous successful CI run to be release evidence.

For **dev12**, independently verify broad external and framework oracles,
recursive points-to/CFG/taint integration and conservative unresolved contexts,
matched memory/time and regression results on real repositories including
the pinned fin workload, the scoped Bandit gate, and the required checks on
the exact release candidate. The pinned Pyright comparison still applies;
record Mypy, Pylint, Semgrep and CodeQL availability/limitations in the
comparable real-project evidence. If hosted runs are disabled, reproduce their
checks locally, listing the interpreter/platform combinations actually tested
and every missing check. The local checker does not attest those missing checks.

For **dev13**, also broaden real-world conventions and dependency-policy
coverage. For **dev14**, additionally verify broader alignment provenance and
other tracing backends. Both inherit the preceding milestone prerequisites.
All require exact-candidate test evidence on the documented supported scope.
Follow the roadmap and independent review before publishing a version.

## Independent source samples

The dev12 preview includes [the pinned CPython calendar numeric witnesses](../benchmarks/external_calendar/README.md)
and separates exact results, abstentions, and contradictory results. It also
checks the [Python reference implementation of bisect](../benchmarks/external_bisect/README.md)
against an independent linear rank oracle; this is not a test of the C accelerator. For an
additional dev13 reference, add `--namespace-reference` to the milestone
command; it needs the pinned Matplotlib and Grimp packages described in the
[architecture preview](dev13-architecture-preview.md). Neither sample verifies
a release on its own.

## Matched resource smoke, without hosted jobs

On Linux, macOS or CPython on Windows, use two trusted local FlowTrellis worktrees and the same
immutable source fixture. For a reproducible candidate comparison, add
`--pin-input-sha256` with the source manifest hash and both `--pin-baseline`
and `--pin-candidate` with the full commit IDs. Pins are checked before and
after measuring; a working tree with uncommitted changes or hidden tracked
changes via Git index flags is not accepted. The JSON reports which pins were
verified. Without these flags the ordinary smoke does not attest provenance:

```sh
python benchmarks/semantic_resource_compare.py ../baseline . ../fixture \
  --tool objects --repeats 5 --require-complete
```

The runner alternates fresh baseline and candidate processes, checks that the
fixture fingerprint did not change, and reports wall-time and peak RSS ratios.
It runs the analyzer, never the target. The runner matches exact function
locations internally and reports only aggregate counts: if one known result
becomes unknown, a newly known result elsewhere cannot hide the loss. Different
known types require review; unstable or mismatched functions make the comparison
incomplete. Equal summaries are not proof of correctness. Verify precision
separately against a labeled oracle. Windows reports peak working set in KiB
from the interpreter process, bypassing the virtual environment launcher.
Compare measurements only across runs on the same platform. The elapsed time
and memory ratios remain descriptive when either analysis hits a limit.

### Comparator evidence, scoped to this candidate

The pinned Pyright 1.1.414 strict reference matrix reproduced 397 native
matches and 383 Pyright matches out of 397, with three missing Pyright
observations. Mypy 2.5.0 and Pyright 1.1.414 each returned nine observations
on the existing reveal probes; both had other diagnostics. Their return-type
granularity is not directly comparable. Pylint 4.2.0 (unused-variable and
unreachable checks only) and Semgrep 1.190.0 (the existing local ruleset, no
network metrics) found no findings on the single benign recursive heap oracle
fixture. That negative check is not positive coverage or cross-tool parity.
CodeQL was not installed in the verification environment.
