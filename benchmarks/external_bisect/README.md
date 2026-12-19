# CPython bisect behavior, audited without execution

```sh
python benchmarks/bisect_behavior.py --strict
python -m unittest discover -s tests -p test_bisect_behavior_benchmark.py -v
```

No optional dependencies, network, or target execution. The benchmark stores
the unchanged [CPython v3.12.0 bisect.py source][source] under the bundled
[CPython PSF license](../external_recursion/LICENSE.cpython.txt). It caps source
size, verifies the complete SHA-256, then checks two explicitly labeled static
views:

- **Full module:** parse all pinned bytes, including the conditional native
  `from _bisect import *` override. The current analyzer conservatively leaves
  all calls from the adapters unresolved in this view. That is a binding
  limitation, not evidence that real `bisect` calls have an incorrect result.
- **Python definitions:** parse only the byte-for-byte prefix containing the
  four original definitions, excluding the native override and alias
  assignments. The prefix digest is recorded separately. This isolates what
  the two engines can prove for the original **Python implementation** after
  explicitly removing the optional native binding; it does not analyze,
  import or test the C acceleration.

## Independent cases

The sample has 24 **exact index** witnesses: left and right ranks on small
sorted lists/tuples, duplicate and negative values, empty/clipped ranges, and
omitted limits. A linear count of values below or at the key supplies the
expected index, independent of the exact source's bisection. The adapter only
returns the success type when the index is exactly that integer; an inferred
nominal `int` alone cannot pass.

Six **in-place insertion** cases use independent oracle slice insertion, then
assert the original object is still observed through its local alias, its
normal return is None, and every final value and length match. Both insert
directions use ordinary equal integer keys; insertion order among equal
values is covered by the exact-rank cases instead.

Two **opaque key controls** check that no reachable result branch is erased.
For the inputs `(0, 1)` and needle 2, valid pure keys can always return 0,
always return 4, or map 0 to 0 and 1 to 4. The annotated call has a normal
exit at index 2, 0, or 1 respectively. This supplies three concrete type
witnesses; an analyzer must preserve them or explicitly abstain. A preserved
union is not proof that it resolved the callback or the call.

## Baseline and verdict

The Python-definition view reaches **24/24 exact-rank heap witnesses** and
**16/24 scalar** (up from 2/24). Excluding `None` from an already non-None
explicit bound now preserves its integer literal. The scalar engine still
retains extra alternatives where it lacks list item or mutation precision.
The heap analysis confirms all six insertions including alias identity and
exact contents. In the full-module
view, neither engine proves an exact rank or insertion. Both views keep all
three possible results for both opaque-key controls. The overall verdict is
**incomplete**, with no concrete contradiction. Equivalent uncertain loop
headers now converge in the projected view. Per-probe limits and evidence
remain separate from module-wide limits.

Both ordinary and strict runs fail if a concrete result conflicts with an
oracle or excludes a known reachable alternative; refreshing JSON cannot
hide that. Strict mode additionally fails on any snapshot drift, including
the adapter digest. Exit status 0 on an **incomplete** report means the scoped
run reproduced without a concrete contradiction, not that every claim is
proven or that a release prerequisite is closed.

[source]: https://github.com/python/cpython/blob/0fb18b02c8ad56299d6a2910be0bab8ad601ef24/Lib/bisect.py
