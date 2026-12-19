# Local advisory snapshots

Optional root file `deadcode-advisories.json`:

```json
{"schema_version":1,"advisories":[{"package":"example","id":"OSV-TEST-1","affected":">=1,<2"}]}
```

The example is synthetic, not a real vulnerability. DC703 matches PEP 440 version constraints against uv and Poetry locked package records, including transitive entries. Supply a trusted, current snapshot. No advisory database is bundled; absence of a snapshot means no advisory matching, not proof of safety. Native OSV event ranges, CVSS, database synchronization and dependency reachability are not implemented.
