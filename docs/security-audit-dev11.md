# Security audit — dev11 work in progress

## First integration corrections

- Specific TLS API rules take precedence over generic DC206 for the same option.
- DC252 excludes assertions inside conventionally named test functions and self_test; this is a heuristic, not a proof of test-only execution.
- Remaining audit: validate SDK signatures, scope-aware resolution, multiple findings per call, review-only severity, full independent positive/negative coverage.
- Supply chain, infrastructure files and competitive benchmark remain outstanding. Version is unchanged until validation.
