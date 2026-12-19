# External module return shapes: reproduction and scope

This measures the **object-analysis return-type report**, not every inference pass in FlowTrellis. All nine top-level functions of two unchanged, third-party formatting modules are included. No package is imported or run for its answers. Both analyzers parse the complete single-module source; no project checkout, package install of Click/boltons, provider access, or online fetch is needed for the measurement. The `.py.txt` suffix keeps fixtures from being imported or collected as Python modules.

## Run offline

From the repository root, with FlowTrellis and `astroid==4.4.1` available:

```sh
python benchmarks/third_party_shapes.py --strict
python -m unittest discover -s benchmarks -p test_third_party_shapes.py -v
```

This baseline was measured on Python 3.12.16. `--strict` compares **all** rows, coverage flags, limit reasons and counts with `benchmarks/third_party_shapes.json`. It does not mean either tool is correct on all rows. Review individual deltas before refreshing the baseline; never regenerate it as a substitute for meeting a release criterion. The separate tests verify provenance, oracle coverage, scoring, and rejection of changed, missing and oversized input. Only the optional full comparison test skips when the pinned Astroid is unavailable; the CLI always requires it.

## Provenance and labels

- **Pallets Click 8.1.8**, [unchanged upstream `src/click/formatting.py`](https://github.com/pallets/click/blob/934813e4d421071a1b3db3973c02fe2721359a6e/src/click/formatting.py). `measure_table` constructs a tuple; `iter_rows` yields (calling it returns a generator, not the yielded tuple); `wrap_text` returns wrapped text; `join_options` returns a pair. The annotations, docstrings, and function bodies supply the contract for valid documented inputs. See `LICENSE.click.txt`.
- **boltons 24.1.0**, [unchanged upstream `boltons/formatutils.py`](https://github.com/mahmoud/boltons/blob/5aed99eb066f563fbad2231498492df8403a643d/boltons/formatutils.py). `construct_format_field_str` and `infer_positional_format_args` return text; `split_format_str` and `tokenize_format_str` accumulate lists; `get_format_args` returns a pair of lists. `split_format_str` is included even though not in `__all__`. See `LICENSE.boltons.txt` and the retained header in the source.

Exact revisions, SHA-256 digests, and inclusive definition line ranges are in the JSON report. Both source files are authenticated before parsing; input size is capped at 16 KiB per module and Astroid alternatives are capped at 32 per function. Native engine limits are reported, not counted as successes. Sources are analyzed in isolation under unique names: unresolved imports may limit precision. The oracle describes coarse nominal return types on successful calls with documented arguments; it measures neither values, element types, exceptional paths, methods, reachability nor decorated APIs. It does not use either analyzer's prediction as ground truth.

## Interpreting the counts

Exact means one known label identical to the expected type; unknown includes missing functions or unanalyzable alternatives; disagreement counts a non-unknown prediction that differs. Per-row `native_listed` distinguishes omission from a listed function with unknown type. Built-in instances and literal nodes are normalized to the same nominal label. A concrete output matching a label is not a proof of soundness. Nine functions in two selected modules are not a representative ecosystem-wide sample or a release gate for full Astroid parity.

## Precision controls and optional release threshold (schema 2)

The external denominator is still **nine**, unchanged. The separate
`synthetic_controls` block reports 13 first-party probes, including shadowed
constructors, annotations that do not constrain runtime values, arbitrary
receiver methods, overloaded addition, conditional and implicit returns,
loop-carried rebinding, and nested/generator scopes. On the open-world probes,
a caller-supplied result can have any type; a concrete prediction is an
unsupported claim. A closed oracle lists every allowed type. A listed unknown
is an abstention and an omitted function is unlisted: neither is an exact
match or evidence of useful precision.

`--strict` detects baseline drift. Add `--require-all-native` to separately
require nine exact native external rows, no limit hits, no incorrect control
predictions, and retention of the four pre-existing exact positive controls.
That threshold applies only to this bounded slice. It does not certify complete
Astroid parity, framework modeling, or any separate release requirement.
