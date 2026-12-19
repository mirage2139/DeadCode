# dev12: Pyright semantic reference gate

Reference: Pyright 1.1.414, MIT-licensed. Reference documentation:
[Type inference](https://github.com/microsoft/pyright/blob/1.1.414/docs/type-inference.md),
[Advanced types](https://github.com/microsoft/pyright/blob/1.1.414/docs/type-concepts-advanced.md).
The native implementation is independently written in Python; no Pyright source
is copied and Pyright is not a runtime dependency.

## Feature inventory (scoped, not a complete Pyright product inventory)

| Area | Native status |
|---|---|
| Scalar literal types and arithmetic | implemented for bounded builtin operands |
| Equality and ordered comparisons | implemented for selected exact builtin literals |
| Tuple shape, indexing, unpacking | finite immutable shape, bounded storage |
| Numeric promotion and bitwise operators | selected builtin operations |
| Conditional return unions | separate bounded branch continuations |
| Contextual call inference | unique module functions and constant defaults |
| None and bool identity guards | implemented on modeled values |
| isinstance | known exact builtin types; no nominal subclass narrowing for unknowns |
| Iteration and loop-carried assignments | finite tuples/direct lists/range and bounded known conditions |
| Coroutine call / await | direct resolvable async functions; awaited result separate |
| Recursive return summaries | bounded contextual fixed point with dependency invalidation; unresolved cycles stay incomplete |
| Generators | distinguish generator and async generator call objects; yielded type not inferred |
| Generic containers, protocols, type variables | not implemented |
| Class hierarchies and dynamic dispatch | plain project-class subset reuses the C3 index; general object mutation and overloads pending |
| Closures, decorators, exceptions, framework models | pending |
| Full type-checking diagnostics and LSP integration | out of current semantic preview scope |

## Reproduce

```sh
python -m pip install . pyright==1.1.414
python benchmarks/run_semantic_matrix.py --strict
python benchmarks/pyright_semantic_parity.py --strict
```

397 deterministic rule-labelled cases over 17 families, including 15 explicit
unknown controls. Labels are derived from Python builtin semantics and manually
specified flow templates, not analyzer output. These are not 397 independent
third-party programs. No target is executed. The corpus generator is committed
and the exact frozen JSON is used by both scanners.

Native: 397 / 397 labels. Pyright: 383 / 397 labels after normalizing literal
types to builtin names. Three recursive probes did not yield a parsed reference
observation and are explicitly counted as missing. Pyright additionally reported
16 diagnostics. All 14 differences are retained in
`benchmarks/competitive/results-pyright-matrix-dev12.json`. These include
Pyright's broader loop union, a default return of Unknown | None, and concrete
types on deliberately unsupported or invalid native controls. They are not 10
proven Pyright bugs. No overall competitive ranking is inferred.

CI pins the external version and verifies the normalized result of every case
against the reference snapshot, as well as native ground truth. Reference
differences are explicit; no parity requirement is silently skipped.

## Optional comparison on a new module

Reuse an already installed npm **Pyright 1.1.414** and Node to compare its
static result shapes with the native object preview:

```sh
PYTHONPATH=src python benchmarks/pyright_object_probe.py path/to/sample.py \
  --pyright-package /trusted/path/node_modules/pyright
```

The optional probe uses the published
[Pyright MIT-licensed CLI](https://github.com/microsoft/pyright/blob/1.1.414/LICENSE.txt)
and its [structured output](https://github.com/microsoft/pyright/blob/1.1.414/docs/command-line.md).
It does not vendor Pyright, install dependencies, or change the scanner.
Run it against standalone modules: it stages one copy without the surrounding
package and invokes only trusted tools outside that source directory.
It adds static `reveal_type` calls to the copy and matches only their exact
report locations. No analyzed Python code or probes are executed.

The report compares coarse return shapes, not identities, effects, or
type-system correctness. Pyright can infer from annotations the native
analysis intentionally does not trust. A Pyright-only observation never
fills in a native unknown. Missing, ambiguous, and unsupported displays
remain explicit. The probe caps the module at 64 KiB, checks up to 32 direct
non-decorated synchronous functions with fixed signatures, and gives the
external process 30 seconds. This is supplementary evidence, not a release gate.
