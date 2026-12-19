# dev11 Bandit compatibility gate

Reference: installed PyCQA Bandit 1.9.4. `benchmarks/bandit_reference.json` is the exported inventory of 75 active plugin and blacklist IDs, not a count of vulnerability classes. `benchmarks/bandit_cases.json` maps each reference ID to candidate native IDs and positive/negative source fixtures. The runtime has no Bandit dependency.

## Reproduction

```sh
python -m pip install . bandit==1.9.4
python benchmarks/bandit_inventory.py
python benchmarks/rule_registry.py --check
python benchmarks/bandit_parity.py --strict
python -m unittest discover -s tests -v
python test_broken_project/run_benchmark.py --strict
```

The parity benchmark checks one representative positive and negative per reference family on identical static files. It validates reference behavior first, fails on missing/duplicate IDs or invalid reference controls, counts unrelated findings separately, and uses the native `bandit_review=True` policy. A sample match is not proof every parameter, severity, confidence, suppression, framework, version or alias matches Bandit. The old independent competitive corpus is a separate measurement.

| Stage | Status / evidence |
|---|---|
| 1 Inventory | 75 active IDs exported from pinned installed Bandit |
| 2 Gap analysis | All 75 mapped; candidates and caveats in fixture matrix |
| 3 Native implementation | All 75 have a representative native match; B404/B603 opt-in |
| 4 Quality | 16 cross-domain ID conflicts removed; representative duplicate and negative regressions covered; broader API audit remains |
| 5 Semantic resolution | Unique local imports, shadowed names, selected constructor assignments resolved; arbitrary aliases, dynamic dispatch and full flow remain limited |
| 6 Regression | Native matrix and prior tests; cross-platform CI must confirm |
| 7 Broken Shop | Expanded static labeled corpus; strict score 59 TP, 0 FP, 0 FN; 30/30 controls, 7/7 graph edges |
| 8 Competitive benchmark | Existing independent corpus and two real targets with Bandit; report in benchmarks/competitive/results-bandit-dev11.json |
| 9 Release gate | Automated CI parity/inventory/registry checks added; version deliberately remains dev10 pending CI and review of full semantic parity |

## Policy decisions and known gaps

- B404 (subprocess import) and B603 (no-shell subprocess call) are broad low-severity reviews, enabled using `bandit_review = true`. Default audits retain actionable shell/path/taint signals without alerting on every ordinary subprocess use. B606 also has a broader opt-in review.
- Native password heuristics intentionally suppress placeholders and short values; this differs from Bandit B105–B107. Severity and confidence are native policy, not copied from Bandit.
- B301 and import families cover selected APIs; XML import/call review is not an XXE proof. B306 and B310 are syntactic review signals.
- B202 archive instance support includes direct `tarfile.open`/`TarFile` assignments; arbitrary factories and runtime Python-version defaults remain unknown. B201/B507/B601 support selected instance constructors, not arbitrary receiver aliases.
- B608 maps direct SQL sinks and selected standalone string constructions. B610 checks Django-context `.extra` calls; the receiver is not fully typed. B615 flags explicit remote model identifiers; dynamic paths cannot be classified reliably.
- B704 distinguishes literal and dynamic `markupsafe.Markup`; Bandit configurable sanitizer extensions and all suppressions are not implemented. B702 is broader review than specific escaping parity.
- The registry covers native syntactic security/infrastructure/supply-chain checks, not all semantic taint rules or other analysis categories.

The per-family result is `benchmarks/bandit_results-dev11.json`. Release criteria remain: a valid exhaustive inventory and representative fixtures, >=95% independent scored precision/recall, no strict benchmark regression, green platform CI, and documented remaining semantic differences. No full parity or production guarantee is claimed.
