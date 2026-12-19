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
| Generators | distinguish generator and async generator call objects; yielded type not inferred |
| Generic containers, protocols, type variables | not implemented |
| Class hierarchies, dynamic dispatch, overload resolution | existing points-to engine is separate; integration pending |
| Closures, decorators, exceptions, framework models | pending |
| Full type-checking diagnostics and LSP integration | out of current semantic preview scope |

## Reproduce

```sh
python -m pip install . pyright==1.1.414
python benchmarks/run_semantic_matrix.py --strict
python benchmarks/pyright_semantic_parity.py --strict
```

389 deterministic rule-labelled cases over 15 families, including 15 explicit
unknown controls. Labels are derived from Python builtin semantics and manually
specified flow templates, not analyzer output. These are not 389 independent
third-party programs. No target is executed. The corpus generator is committed
and the exact frozen JSON is used by both scanners.

Native: 389 / 389 labels. Pyright: 379 / 389 labels after normalizing literal
types to builtin names. All 389 reference observations were present and
normalizable. Pyright additionally reported 15 type diagnostics on intentionally
invalid or unresolved inputs. The 10 differences are retained in
`benchmarks/competitive/results-pyright-matrix-dev12.json`. These include
Pyright's broader loop union, a default return of Unknown | None, and concrete
types on deliberately unsupported or invalid native controls. They are not 10
proven Pyright bugs. No overall competitive ranking is inferred.

CI pins the external version and verifies the normalized result of every case
against the reference snapshot, as well as native ground truth. Reference
differences are explicit; no parity requirement is silently skipped.
