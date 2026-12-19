# dev11 Bandit parity release gate

Reference: Bandit 1.9.4 (same version as dev10 competitive benchmark).
Inventory must be verified against the installed reference, including blacklist IDs.
A candidate mapping is not verified parity.

| Bandit ID | DeadCode candidate | Status |
|---|---|---|
| B101 | DC252 | partial: test exclusion policy |
| B102 | DC201 | candidate |
| B103 | DC227 | partial: chmod only |
| B104 | DC245 | partial: server APIs only |
| B105 | DC208 | partial: credential heuristics |
| B106 | DC208 | partial |
| B107 | DC208 | partial |
| B108 | DC215 | gap: hardcoded temporary paths |
| B110 | DC210 | candidate |
| B112 | none | gap: try/except/continue |
| B113 | DC225, DC255 | partial: HTTP API coverage |
| B201 | DC279, DC2717 | partial: Flask instance resolution |
| B301 | DC203, DC214, DC238 | candidate |
| B303 | DC204, DC209, DC246 | candidate |
| B304 | DC222 | candidate |
| B305 | DC223 | candidate |
| B306 | DC215 | candidate |
| B307 | DC201 | candidate |
| B308 | DC230 | candidate |
| B311 | DC216 | partial: random APIs |
| B501 | DC206, DC271 | candidate |
| B506 | DC214 | candidate |
| B602 | DC202 | partial: shell argument classification |
| B608 | DC207, DC212 | partial: SQL patterns |
| B701 | DC228 | partial: default autoescape |
| B702 | none | gap: Mako escaping |

This is a preliminary subset, not an exhaustive reference inventory.
Next: generate the authoritative inventory from installed Bandit, validate every mapping with independent fixtures, add missing coverage, run CI and competitive benchmarks.

Release gates: all applicable reference IDs mapped and verified or explicitly documented as out of scope; positive and negative fixtures; independent corpus precision and recall >=95%; no regression in existing strict benchmark; all CI jobs green. Do not bump version until gates pass.
