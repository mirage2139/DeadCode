# Broken Shop — interactive static-analysis test application

A disposable shop with an in-memory SQLite database, real registration and login
logic, customer/admin roles, catalog, orders, cancellation, simulated async payment,
and a local JSON HTTP API. The application is deliberately a **test fixture**, not
a deployable shop. Use only dummy names and passwords; nothing persists.

## Run (PowerShell or any shell)

From the repository root, with DeadCode installed:

```powershell
python .\test_broken_project\main.py
python .\test_broken_project\main.py --self-test
python .\test_broken_project\main.py --api
```

The menu and API require only Python 3.11+ standard library. Choose Login (2),
then use a demo account:

| User | Demo password | Role |
| --- | --- | --- |
| Alice | demo-alice | customer |
| Bob | demo-bob-1 | customer |
| admin | demo-admin | admin |

Choose Catalog (3), create an order (4), list orders (5), pay (6) or cancel (7).
Admin report (8) requires an admin; logout (9) returns to guest mode.
Ctrl+C, EOF or 0 close the session without a traceback. Payment is simulated in
credits; no external service or real payment is involved. Inventory is a fixed catalog.

### Local API

Start `--api` in a separate terminal. In PowerShell:

```powershell
$base = 'http://127.0.0.1:8765'
Invoke-RestMethod "$base/catalog"
$session = Invoke-RestMethod "$base/login" -Method Post -ContentType 'application/json' -Body '{"name":"Alice","password":"demo-alice"}'
$headers = @{ Authorization = "Bearer $($session.token)" }
$order = Invoke-RestMethod "$base/orders" -Method Post -Headers $headers -ContentType 'application/json' -Body '{"product":"Keyboard","quantity":2}'
Invoke-RestMethod "$base/orders" -Headers $headers
Invoke-RestMethod "$base/pay" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{id=$order.id} | ConvertTo-Json)
```

Other routes: POST /register (name/password), POST /cancel (id),
POST /logout, GET /admin (admin only). The service binds to loopback only,
uses temporary bearer tokens, is single-threaded, and has no TLS, rate limits,
or production session handling. Do not expose it or use real credentials.

## Architecture and intentional findings

- `main.py`: CLI, dispatch, context-managed database lifetime.
- `shop/database.py`, `users.py`, `auth.py`: parameterized persistence,
  password hashing, roles; isolated legacy SQL/hash examples.
- `shop/service.py`, `payments.py`, `reports.py`: order lifecycle,
  async simulated payment with inheritance, reporting.
- `shop/api.py`: runnable local HTTP server; shares the service and authorization.
- `shop/lab.py`, `static_cases/`: static-only cross-module SQL, callbacks,
  alias and field flows, inheritance, await, shell, pickle, dynamic execution,
  filesystem, containers, secrets, and FastAPI route models.
- `shop/cycle_a.py`, `cycle_b.py`, `validation.py`: import cycle,
  unused/dead code and unreachable statements.
- `requirements.txt`: intentionally duplicate/unbounded declarations for audit;
  not a runtime installation guide. FastAPI is only a static model fixture.
- `Dockerfile` / `.dockerignore`: optional isolated terminal demo container;
  from this directory run `docker build -t deadcode-demo .` then
  `docker run --rm -it --network none deadcode-demo`. No static_cases copied.
  Docker is not required for tests.

The menu and HTTP API never import static_cases or shop.lab, and never invoke
unsafe_search, unsafe_lookup, legacy_hash or legacy_report. Do not call these
functions manually. The fixture contains intentionally hazardous syntax solely
for source analysis. Safe controls test bound SQL parameters, overwritten and
independent object fields, independent container keys, constant branches,
unreachable code, JSON parsing, modern password hashing and placeholder secrets.

## Analyze and score

```powershell
deadcode-suite audit .\test_broken_project --context -v --fail-on never
deadcode-suite taint .\test_broken_project --context -v
deadcode-suite graph .\test_broken_project
deadcode-suite profile .\test_broken_project
python .\test_broken_project\run_benchmark.py
python .\test_broken_project\run_benchmark.py --json
python .\test_broken_project\run_benchmark.py --strict
```

`ground_truth.json` contains manually labeled rule/location pairs with stable
source-comment anchors. The runner resolves anchors to current lines, scores
deduplicated raw (not correlated) findings from the actual SDK, and prints
TP, FP, FN, precision and recall plus explicit negative-control passes.
Any unexpected occurrence of a scored rule anywhere in the fixture counts as
FP; rules outside the selected set are reported separately, not silently counted
as correct or incorrect. A syntax finding such as DC201 may be a TP even when
the corresponding flow is a negative DC211 control. This measures rule behavior,
not actual exploitability or general analyzer accuracy. Environment-specific
findings, complexity, import cycles and other unscored heuristic rules are not
included in precision/recall. The runner excludes itself from scanning.

Graph edge coverage is scored separately against seven known direct calls, not
mixed into finding precision. Default exit is 0 for a completed measurement;
`--strict` returns 1 for any scored FP/FN or missing expected edge. Invalid
labels and incomplete scans fail rather than report misleading scores.

## Historical dev8 limitations

Verified on Python 3.12 with DeadCode 0.1.0.dev8:
- DC207 detects dynamic SQL at `shop/database.py:unsafe_search`, but DC212 is
  missing for the untrusted input from `shop.lab:cross_module` through
  `with connect() as db` and normalize. The direct SQL fixture is detected.
  Ground truth intentionally retains this FN; this change does not fix the core.
- The Call Graph misses the Shop constructor and methods in the context-managed
  self-test and `Shop.totals` from `reports.summary(shop: Shop)`.
  Only 2/7 expected direct edges were observed. Missing modeled reachability is
  not proof that code is dead.
- Audit and profile counts differ by design in dev8: audit runs six categories,
  profile runs only code/security/architecture. Local baseline: 67 vs 62 raw
  findings (delta 5); env results can vary by interpreter/installations.
  Compare identical check sets when assessing performance or finding counts.
- Scored baseline: TP 36, FP 0, FN 1; precision 100%, recall 97.30%;
  12/12 explicit negative controls. These are fixture-specific measurements,
  not a claim of production-grade detection.

## dev9 regression results

The unchanged ground truth now reports 37 TP, 0 FP, 0 FN, 12/12 negative
controls and 7/7 expected call edges. The previously missing DC212 and five
graph edges are detected. Use `--strict` to guard the fixture in CI.
The original dev8 observations above remain historical. To compare counts in
dev9, use `deadcode-suite audit test_broken_project --checks all --environment active`
and `deadcode-suite profile test_broken_project --checks all --environment active`.
The legacy profile default is still three checks, explicitly shown in output.


## dev10 regression results

Ground truth is unchanged: TP37, FP0, FN0; 12/12 negative controls and 7/7
expected direct graph edges. The runner now profiles the exact same check set
and active environment as its audit (locally 68/68 raw findings, delta 0).
The old profile CLI default of three checks remains compatible.

## Security expansion audit

The static-only security_matrix.py adds 12 positive and 12 negative labeled configuration examples using real import aliases. It is not imported by the shop and must not be executed. Run the existing strict benchmark to score the new labels alongside the original corpus. Optional SDKs are not required for static analysis.

## Expanded security benchmark (dev11 candidate)

`static_cases/bandit_regression.py` adds static-only alias, TLS, template,
credential-deserialization, SSH, model revision and URL control examples. These
fixtures must not be imported by the application. The manually labeled strict
benchmark now scores 59 positives, 30 negative controls and 7 graph edges.
