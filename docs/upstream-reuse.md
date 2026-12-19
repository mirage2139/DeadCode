# Optional reference engines

FlowTrellis keeps its default analyzer and its confidence levels unchanged.
Reference tools provide separate evidence; agreement at a location is not proof
of dead code, and disagreement neither suppresses a finding nor authorizes a
deletion. Dependencies below are opt-in, not bundled copies of upstream code.

## Vulture: unused code and unreachable locations

[Vulture 2.16](https://github.com/jendrikseipp/vulture/releases/tag/v2.16)
is distributed under the [MIT license](https://github.com/jendrikseipp/vulture/blob/v2.16/LICENSE.txt).
The adapter uses the installed engine instead of reimplementing its
unused-code detector:

```sh
python -m pip install ".[vulture-reference]"
python -m flowtrellis.vulture_reference ./project --min-confidence 60
```

FlowTrellis performs only its native code-quality checks. Vulture receives
the same discovered Python input, in memory, without executing the target
or loading a target-supplied Vulture configuration or whitelist. The report
groups the starting line of unused imports, unused variables and unreachable
statements as matched locations, native-only or Vulture-only. Same-line
findings are grouped: this is not exact symbol matching. Differences in
lexical scope, ignore behavior, confidence and unreachable ranges can
produce unmatched locations. Functions and classes are intentionally out of
scope for the current comparison.

Input is limited to 1,024 scanned files and 16 MiB for the reference pass.
Incomplete native or reference analysis is reported separately. The command
does not modify code or replace findings in ordinary audit output.

## Grimp: import-graph cross-check

The dev13 reproduction calls [Grimp 3.21's public API](https://grimp.readthedocs.io/en/stable/usage.html)
([BSD-2-Clause at the pinned release](https://github.com/python-grimp/grimp/blob/058037822cd84a2a2ea0cd1fe611348263c30121/LICENSE)).
Run the [standalone benchmark](dev13-architecture-preview.md) to compare the
import graph and permitted-gateway path rules against the same pinned package
bytes. Grimp is not a default package dependency. Its report is not used to
suppress native findings or to infer module-scope phases.

## Pyright: separate return-shape observations

The [Pyright 1.1.414 MIT CLI](https://github.com/microsoft/pyright/blob/1.1.414/LICENSE.txt)
runs on a temporary static single-module probe. See the [reproduction
instructions](pyright-parity.md). Pyright may use declared annotations;
which analyzer could report a type is evidence, not proof of the runtime
result and not a reason to replace an unknown in the native analysis.
Astroid remains a separately installed benchmark reference; its
[LGPL-2.1-or-later code](https://pypi.org/project/astroid/4.4.1/) is not copied
into FlowTrellis.

## Deterministic check loop for coding agents

The native `verify` command is the single entry point for the usual
write-check-fix loop. It always operates offline, never runs target code,
never asks a model for a verdict, and never edits a finding or source file.
Use the external references above or separate trusted tests only when
the default native evidence is insufficient.
