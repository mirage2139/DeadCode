# CPython recursion-shaped return evidence (local, no target execution)

From an installed FlowTrellis checkout:

```sh
python benchmarks/recursive_external.py --strict
python -m unittest discover -s tests -p test_recursive_external_benchmark.py -v
```

The complete, unchanged [CPython v3.12.0 files at 0fb18b0](https://github.com/python/cpython/tree/0fb18b02c8ad56299d6a2910be0bab8ad601ef24/Lib)
are kept as `.py.txt` under the bundled PSF license. Neither analyzer imports
nor runs these files. The verifier checks the complete bytes and a 24 KiB cap
per file before passing any to a parser. There are no package downloads or
GitHub Actions dependencies. The committed JSON retains origins, digest,
definition and self-call locations, budgets and genuine unknowns.

## Oracle and results

The positive population is all top-level functions with syntactic bare-name
self-calls in these three modules. This excludes class members, nested scopes,
mutual recursion and arbitrary dynamic calls; a syntactic call is not a
runtime reachability proof. The external modules are selected, not a random
ecosystem sample. Labels describe nominal successful return shapes, not
termination, exception behavior or element types:

- **`glob._iglob` and `glob._rlistdir`: generator.** A call produces a
  generator object; following recursive paths or inferring the yielded item
  is unnecessary for that outer type. Both engines match these labels.
- **`gettext._parse`: tuple.** Normal returns package the translated
  expression and token, even when a nested parser call supplied their values.
  Both engines abstained. The heap analysis also records a call-depth limit.
- **`rlcompleter.get_class_members`: list.** The start value from built-in
  `dir` is a list; concrete normal returns accumulate lists from base-class
  calls. Both engines abstained.

The separate negative controls do not assert undocumented input types.
`glob._join` can return the caller-supplied argument directly on its
short-circuit path, and `gettext._as_int` returns the input unchanged after
checking its rounding protocol. A single nominal type cannot cover their open
inputs. Both engines abstained; that is not credited as a positive match.

The results are **2 exact and 2 unknown** on the four recursive functions, with
zero concrete disagreements. No scalar recursive context was resolved on this
slice; the two positives show generator classification, not a recursive
fixed point. Strict checks reproduce this snapshot; passing strict mode does
not close any dev12 release or external-parity prerequisite.
