# Toolz real-package behavior probe

This is a local, opt-in measurement, not a release gate or an installed
integration. It uses three **unchanged modules** from the
[Toolz 1.0.0 distribution](https://pypi.org/project/toolz/1.0.0/):
`dicttoolz.py`, `functoolz.py` and `itertoolz.py`. The inputs are about 64 KB
of Python source from a 56 KB wheel. None of the third-party source is
vendored. No dependency is installed, imported or run for this measurement.
All fixture calls exist only as Python text passed to the static analyzers.

## Run offline after acquiring the wheel

Download the named wheel separately once (or transfer a trusted copy into the
offline environment). For example:

```sh
python -m pip download --only-binary=:all: --no-deps "toolz==1.0.0" -d reference
python benchmarks/toolz_behavior.py reference/toolz-1.0.0-py3-none-any.whl --strict
FLOWTRELLIS_TOOLZ_WHEEL=reference/toolz-1.0.0-py3-none-any.whl \
  python -m unittest discover -s tests -p test_toolz_behavior_benchmark.py -v
```

The benchmark itself never downloads. It verifies the whole wheel against
SHA-256 `292c8f1c4e7516bf9086f8850935c799a874039c8bcf959d47b600e4c44a6236`
before opening the ZIP. It reads only fixed source members, with archive and
member size limits, never extracts files or imports the target. The measured
member and generated-adapter digests are recorded in the JSON snapshot. Set the environment variable
using the equivalent syntax in PowerShell if needed. Without it, the focused
tests still check the oracle inventory, outcome scoring and file rejection;
only the exact external measurement test skips.

## Oracle and measured boundary

The checker analyzes first-party call adapters against the real, unchanged
package modules in one static project. The tool does not evaluate these
adapters in Python. Independent labels come from the source contracts and
normal return expressions, not FlowTrellis predictions:

- **13 mapping calls** cover every `dicttoolz.__all__` name with ordinary
  builtin inputs: the default constructor returns a dictionary, and the
  chosen `get_in` call selects an integer leaf. This does not claim that a
  caller-provided factory produces a builtin dictionary.
- **10 iteration calls** sample generator outer shape, lazy iteration,
  boolean predicates, counts and mapping accumulation. No conclusion is made
  about generator element types or effects when an iterator is consumed.
- **4 effect witnesses** distinguish identity preservation from allocation
  of fresh mappings plus exact result slots and preservation of original contents. A distinct
  fallback type makes incorrect branch inference visible. These are labeled
  adapter outcomes, not proofs of purity on arbitrary inputs.
- **5 open-input controls** cover identity, arbitrary callbacks, a nested
  value/default, an iterable item, and a user-supplied mapping factory. A
  predicted concrete result type is not justified for these unconstrained
  inputs; unknown is abstention, never a successful positive.

On the base candidate, scalar inference got **4/27** closed rows exactly
right and heap inference **4/27**, with 23 abstentions each. The two sets of
hits differ: scalar recognizes four generator shapes, while heap recognizes
three generator shapes and the real cross-module `identity` alias witness.
Both abstain on all five open controls. Mapping defaults and local mutation
paths from the other three effect witnesses remain gaps, not hidden passes.

`--strict` reproduces the full committed observations, including abstentions
and reported limits. A baseline change calls for comparison of every changed
row and its justification, not automatic promotion. This slice is one
package, not full framework semantics, a real-project performance report,
or sufficient evidence to release dev12.
