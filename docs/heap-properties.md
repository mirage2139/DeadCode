# Optional Hypothesis heap-quality check

From the repository checkout, install the **optional** local checker in your
test environment. Hypothesis is not part of the default FlowTrellis install.

```sh
python -m pip install 'hypothesis==6.151.9'
python benchmarks/heap_properties.py --examples 192 --save heap-counterexample.json
python -m unittest discover -s tests -p test_heap_properties.py -v
```

Hypothesis is pinned so result discovery and shrinking do not silently change
with a new framework version. The runner is deterministic for this version
and interpreter (no feedback database, time deadline, clock or network
inputs). `--examples` sets the search budget per mode. The reported counts are
evaluations, not a coverage or proof statement. If no mismatch is found,
`counterexample` is null and no file is written.

Three properties are checked:

1. **Finite:** an independent, fixed iterative oracle mutates real Python
   lists and dicts. The analyzer sees separately rendered recursive source
   containing at most three mutation rounds. The checks compare the normal
   return kind, exact allocation/alias identity, both final container values
   and their cardinality. A per-slot type check distinguishes e.g. `True`
   from `1`. Possible input variants include explicit shared aliases, swapping
   the two arguments, overlapping stores and distinct objects with equal
   contents.
2. **Opaque:** an arbitrary callback can mutate a slot, so an unsupported
   concrete type or allocation/field proof is a failure, not success.
3. **Divergent:** the specially constructed recursion without a normal exit
   is parsed but **never called**. The report must abstain and retain an
   incompleteness reason.

When a mismatch is found, the runner shrinks a declarative owned input and
prints the failing scenario, generated source, independent oracle and analyzer
evidence. `--save` saves the first minimized result to a **new** file; it never
overwrites an existing artifact. Replay later even without Hypothesis:

```sh
python benchmarks/heap_properties.py --replay heap-counterexample.json
```

Replay reconstructs the source from a validated, bounded declaration and
ignores stored code, oracle values and static output. Generated source and
arbitrary project code are never executed. Exit 0: no mismatch was found
within the budget (or replay passes); exit 1: a mismatch is present; exit 2:
invalid fixture invocation, missing pin for generation, or an artifact error.
None of these checks generalizes to arbitrary Python, dynamic framework
behavior, or a full dev12 release.
