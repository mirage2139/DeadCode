# Pinned CPython calendar numeric witnesses

`calendar.py.txt` is the unchanged `Lib/calendar.py` from CPython 3.12.0,
commit [0fb18b02c8ad](https://github.com/python/cpython/blob/0fb18b02c8ad56299d6a2910be0bab8ad601ef24/Lib/calendar.py).
Its SHA-256 is `33902e316ef7f4f7e1c686767a124a98b7ac4c7562ae921aa40d5b1a10066a00`;
the byte cap and digest are checked before parsing. The distribution and
license terms are in the [adjacent CPython license](../external_recursion/LICENSE.cpython.txt).
The verified source is preserved as the prefix of an analysis-only copy
with small generated witnesses appended. The target module and witnesses
are never imported or executed.

```sh
PYTHONPATH=src python benchmarks/calendar_numeric_external.py --strict
```

This is a fixed sample, not the entire module or a ranking of analyzers.
The 19 closed calls have requirements labeled from the documented proleptic
Gregorian rules, not from either analyzer or by executing the fixture:

- A leap year is divisible by 4, except centuries not divisible by 400.
  Intervals count leap years in [start, end), including year zero when in range.
- Month rollovers reconstruct the adjacent (year, month) pair, not just its
  tuple type. February 1900 has 28 days; February 2000 has 29.
  February 1, 2000 is Tuesday, represented as 1 in the Monday-based calendar.
- The Unix epoch at UTC midnight starts at 0; its immediately preceding
  second is −1. These labels also check whether either engine abstains on
  behavior that depends on datetime rather than plain arithmetic.

Each closed call has a shape probe and a separate value witness. A witness
returns one marker type on the independently expected value and another
otherwise. Tuple witnesses include size and every coordinate. Both markers
on a closed call mean the analyzer did not establish the value; a known
mismatch-only marker is a contradiction. Shape and value are scored separately.

Two open controls require both normal exits to remain possible. For the leap
test, 2000 reaches the good marker and 1900 the other. For the prior-month
test against (2023, 12), (2024, 1) reaches the good marker and (2024, 2) the
other. An unknown on these inputs is an abstention; choosing just one marker
is an unsound refinement relative to the witnesses. The strict command rejects
contradictions independently of the snapshot comparison.

On this snapshot the scalar engine matched 15/19 shapes and 14/19 value
witnesses. Bounded short-circuit evaluation of proven builtin truthiness
raised the heap result from 4/19 to 10/19 shapes and exact value witnesses
on six closed `isleap` cases. Exact immutable integer updates to bound locals
now raise both results to 14/19, recovering the four `leapdays` intervals.
The remaining five still abstain. Both engines kept both exits for the
two open controls. There were no concrete contradictions or module-limit
flags. These numbers characterize only the
pinned calls and the modeled output types; they do not establish Python
semantic parity.
