# Object inference explanations (preview)

`Analyzer(root).explain_heap("package.module:function", max_events=128)`
returns the normal object report and discovery errors. In that report,
`heap_explanation` is separate from results and limit status. Use
`Analyzer(root).objects(include_explain=True)` to collect observations for
all analyzed roots. `explain_function` filters evidence, not the native
analysis itself.

Events identify the root function's analysis, the actual frame, a
project-relative file path, a one-based line and a zero-based column.
Reasons distinguish opaque calls, writes, reads, unsupported control flow,
lost facts through widening, and resource limits. Positive events are
breadcrumbs for modeled allocations, writes, return sites and tail cuts.
An unresolved location or missing edge does not prove that behavior cannot
occur, and a tail cut is not evidence that a call terminates.

Observations are deterministic and deduplicated. The default cap is 128;
choose 1–512. Explicit limits take precedence over uncertainty reasons,
which in turn take precedence over contextual events. `truncated` indicates
omissions; `function_found` distinguishes an unavailable filter from an
empty explanation. Source text, slot keys, literals, and internal heap IDs
are not included. The analysis does not import, run, or edit the target.

From a coding agent, `flowtrellis verify ./project --scope code --heap package.module:function`
adds this evidence to the same JSON gate. Modeled identity tests can distinguish
definite aliases from disjoint allocations. The report can also locate modeled
list/dict mutations and a rejected tail-cycle proof. Unavailable, limited or
unknown requested heap evidence is separate from the code finding count and
keeps the overall verification incomplete.
