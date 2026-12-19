# Local advisory snapshots

Optional root file `deadcode-advisories.json`:

```json
{"schema_version":1,"advisories":[{"package":"example","id":"OSV-TEST-1","affected":">=1,<2"}]}
```

The example is synthetic, not a real vulnerability. DC703 matches PEP 440 version constraints against uv and Poetry locked package records, including transitive entries. Supply a trusted, current snapshot. No advisory database is bundled; absence of a snapshot means no advisory matching, not proof of safety. An offline importer supports PyPI ECOSYSTEM event ranges and explicit versions. GIT/SEMVER ranges, CVSS, database synchronization and dependency reachability are not implemented.

Import trusted local OSV JSON files with `python -m deadcode_suite.osv_import input.json --output deadcode-advisories.json`. The importer refuses to overwrite an existing output. It does not download data.

Refresh the shared user cache explicitly with `python -m deadcode_suite.advisory_cache --refresh`. The official PyPI OSV ZIP is downloaded over HTTPS, bounded, parsed without extraction, and replaced atomically. Project-local snapshots take precedence. Interactive text CLI security scans of locked projects refresh missing or older-than-24-hour snapshots. Use --offline or DEADCODE_OFFLINE=1 to disable. SDK, CI, JSON/SARIF, profile and benchmark do not auto-refresh. Failed refresh preserves the previous snapshot.
