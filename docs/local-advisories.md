# Local advisory snapshots

Optional root file `deadcode-advisories.json`:

```json
{"schema_version":1,"advisories":[{"package":"example","id":"OSV-TEST-1","affected":">=1,<2"}]}
```

The example is synthetic, not a real vulnerability. DC703 matches PEP 440 version constraints against uv and Poetry locked package records, including transitive entries. Supply a trusted, current snapshot. No advisory database is bundled; absence of a snapshot means no advisory matching, not proof of safety. An offline importer supports PyPI ECOSYSTEM event ranges and explicit versions. GIT/SEMVER ranges, CVSS, database synchronization and dependency reachability are not implemented.

Import trusted local OSV JSON files with `python -m deadcode_suite.osv_import input.json --output deadcode-advisories.json`. The importer refuses to overwrite an existing output. It does not download data.
