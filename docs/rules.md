# Native rule catalog

| Rule | Category | Severity | Confidence | Description |
| --- | --- | --- | --- | --- |
| DC101 | code | low | medium/low | Possibly unused module import |
| DC102 | code | low | high | Statement after unconditional terminator |
| DC103 | code | low | high | Estimated branching complexity above configured threshold |
| DC104 | code | low | low | Module-level function without a project name reference |
| DC105 | code | low | low | Module-level class without a project name reference |
| DC106 | code | low | medium | Unread local binding in a lexical function scope |
| DC107 | code | low | low | Unread parameter in a lexical function scope |
| DC108 | code | low | low | No modeled path from graph roots (opt-in closed-world mode) |
| DC109 | code | low | medium | Statement unreachable in modeled CFG |
| DC201 | security | high | medium | Dynamic execution via eval/exec |
| DC202 | security | medium | medium | Subprocess with literal shell=True |
| DC203 | security | high | medium | Potentially unsafe pickle/dill deserialization |
| DC204 | security | low | medium | Legacy hashing algorithm |
| DC205 | security | low | medium | Bare exception handler |
| DC206 | security | high | medium | Explicitly unverified TLS configuration |
| DC207 | security | medium | medium | Potential dynamically constructed database query |
| DC208 | security | medium | medium | Possible literal credential by sensitive context or known format |
| DC209 | security | high | medium | Legacy fast hash applied to a password-like value |
| DC210 | security | low | medium | Exception handler with only pass statements |
| DC211 | security | high | medium | Modeled input-to-dangerous-sink path with trace |
| DC212 | security | high | medium | Possible untrusted input flow to SQL-like execution method |
| DC213 | security | medium | medium | Possible untrusted input flow to filesystem path operation |
| DC301 | dependencies | low | high | Duplicate direct requirement |
| DC302 | dependencies | info | high | No explicit version constraint or URL |
| DC401 | repo | low | high | Conventional README missing |
| DC402 | repo | low | high | Conventional license file missing |
| DC403 | repo | low | high | Root gitignore missing |
| DC404 | repo | info | high | Conventional test location missing |
| DC501 | env | medium | high | Selected Python violates requires-python |
| DC502 | env | medium | high | Direct dependency missing from selected environment metadata |
| DC503 | env | medium | high | Installed direct dependency violates constraint |
| DC504 | env | info | high | Project-local virtual environment metadata selected |
| DC601 | architecture | medium | medium | Potential local import cycle |

Severity is a default review priority, not a guarantee of impact.
See [limitations](architecture.md#scope-and-trust-boundaries).
