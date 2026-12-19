# dev12 work in progress: semantic preview

The package remains **0.1.0.dev11**. This incremental, opt-in implementation
does not satisfy the dev12 release criteria.

```sh
deadcode-suite semantic . --format json
python benchmarks/semantic_preview.py --strict
```

SDK: `Analyzer(root).semantic(budget=5000, depth=8)` returns a report and
discovery errors. Report rows give top-level function names and possible
return type names, or null (unknown). Literal values never appear in reports.
The CLI returns 2 on discovery errors or exhausted evaluation/recursion limits.

The finite abstract domain tracks bounded scalar literals and type unions.
It joins branches, prunes known conditions, narrows singleton identity checks,
models a restricted set of integer/string operations and short-circuit
expressions, and memoizes bounded argument-sensitive calls. Direct imports
and unambiguous aliases use the existing lexical resolver. Only constant
defaults are evaluated. There is no execution, import or inspection of the
target runtime. This is a conservative approximation *within the modeled
subset*, not a proof of types for arbitrary Python.

Limitations: mutable global state, monkey-patching, side effects, arbitrary
aliases, methods and descriptors are not modeled. Decorated functions,
unknown calls, unsupported statements (including loops, try blocks and
nested functions), dynamic imports, varargs and recursion can produce unknown
results. Exception reachability and runtime effects are not guaranteed.
Annotations are not treated as runtime proofs. The preview does not suppress
existing security findings and is not currently connected to taint flow.
The budget flag includes both depth and step limits.

The 9 manually labeled cases in Broken Shop are separate from the existing
security score; three are explicit unknown controls. They are small
self-authored fixtures, not a third-party benchmark. The existing competitive
corpus remains a separate frozen code/security regression comparison, not
a semantic-engine accuracy test.

Release gate remains unchanged: 300+ tests, 300+ independently labeled semantic
scenarios, no dev11 regression, complete Bandit representative coverage,
external benchmark comparison, real projects including fin, measured resource
usage and fully passing CI. The preview is not a dev12 release.
