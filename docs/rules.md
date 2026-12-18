# Native rule catalog

| Rule | Category | Severity | Confidence | Description |
| --- | --- | --- | --- | --- |
| DC101 | code | low | medium | Possibly unused module import |
| DC102 | code | low | high | Statement after unconditional terminator |
| DC103 | code | low | high | Estimated branching complexity above configured threshold |
| DC201 | security | high | medium | Dynamic execution via eval/exec |
| DC202 | security | medium | medium | Subprocess with literal shell=True |
| DC203 | security | high | medium | Potentially unsafe pickle/dill deserialization |
| DC204 | security | low | medium | Legacy hashing algorithm |
| DC205 | security | low | medium | Bare exception handler |
| DC301 | dependencies | low | high | Duplicate direct requirement |
| DC302 | dependencies | info | high | No explicit version constraint or URL |
| DC401 | repo | low | high | Conventional README missing |
| DC402 | repo | low | high | Conventional license file missing |
| DC403 | repo | low | high | Root gitignore missing |
| DC404 | repo | info | high | Conventional test location missing |
| DC501 | env | medium | high | Scanner Python violates requires-python |
| DC502 | env | medium | high | Direct dependency missing in active environment |
| DC503 | env | medium | high | Installed direct dependency violates constraint |
| DC601 | architecture | medium | medium | Potential local import cycle |

Severity is a default review priority, not a guarantee of impact.
See [limitations](architecture.md#scope-and-trust-boundaries).
